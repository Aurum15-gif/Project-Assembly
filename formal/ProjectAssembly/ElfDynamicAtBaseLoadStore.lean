import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.ElfDynamicAtBaseLoadStore

open ProjectAssembly.BootRangeBytes

/-- NASM encoding of MOV RAX,[R13+32] followed by MOV [R14+64],RAX.
The first instruction reads ELF64_LOAD_PLAN.load_bias; the second publishes
that value into ELF64_EXEC_ARGS.interp_base. -/
def dynamicAtBaseLoadStoreListing : List (List Nat) :=
  [[0x49, 0x8B, 0x45, 0x20, 0x49, 0x89, 0x46, 0x40]]

def dynamicAtBaseLoadStoreImage : List Nat := dynamicAtBaseLoadStoreListing.flatten

theorem certificate_matches :
    String.ofList (dynamicAtBaseLoadStoreListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfDynamicAtBaseLoadStore.hex") := by
  decide +kernel

theorem window_length : dynamicAtBaseLoadStoreImage.length = 8 := by
  decide +kernel

/-- The linker-map symbol is bound by verify_artifacts.py to these exact
instruction bytes in the production kernel image. -/
structure Linked (kernel : List Nat) (loadStore : Nat) : Prop where
  loadStoreBytes : (kernel.drop loadStore).take 8 = dynamicAtBaseLoadStoreImage

/-- Little-endian qword loaded from ELF64_LOAD_PLAN.load_bias. -/
def readLE (memory : ByteMemory) (address width : Nat) : Nat :=
  (List.range width).foldl
    (fun acc index => acc + memory (address + index) * 256 ^ index) 0

/-- Abstract effect of the two MOV instructions: copy the load-plan bias into
the exec argument field consumed by the Linux stack writer. -/
def executeDynamicAtBaseLoadStore (memory : ByteMemory)
    (planBase argsBase : Nat) : ByteMemory :=
  writeLE memory (argsBase + 64) 8 (readLE memory (planBase + 32) 8)

def executeCertifiedInstruction (instruction : List Nat)
    (memory : ByteMemory) (planBase argsBase : Nat) : ByteMemory :=
  if instruction = dynamicAtBaseLoadStoreImage then
    executeDynamicAtBaseLoadStore memory planBase argsBase
  else memory

theorem dynamic_at_base_copies_load_bias (memory : ByteMemory)
    (planBase argsBase loadBias i : Nat)
    (fieldValue : readLE memory (planBase + 32) 8 = loadBias)
    (inside : i < 8) :
    executeDynamicAtBaseLoadStore memory planBase argsBase
      (argsBase + 64 + i) = digit loadBias i := by
  unfold executeDynamicAtBaseLoadStore
  rw [fieldValue]
  have lo : argsBase + 64 ≤ argsBase + 64 + i := by omega
  have hi : argsBase + 64 + i < argsBase + 64 + 8 := by omega
  rw [writeLE_inside memory (argsBase + 64) 8 loadBias
    (argsBase + 64 + i) lo hi]
  simp

theorem linked_instruction_matches {kernel : List Nat} {loadStore : Nat}
    (linked : Linked kernel loadStore) :
    (kernel.drop loadStore).take 8 = dynamicAtBaseLoadStoreImage :=
  linked.loadStoreBytes

theorem linked_dynamic_at_base_copies_load_bias {kernel : List Nat}
    {loadStore : Nat} (linked : Linked kernel loadStore)
    (memory : ByteMemory) (planBase argsBase loadBias i : Nat)
    (fieldValue : readLE memory (planBase + 32) 8 = loadBias)
    (inside : i < 8) :
    executeCertifiedInstruction ((kernel.drop loadStore).take 8) memory
      planBase argsBase (argsBase + 64 + i) = digit loadBias i := by
  rw [linked.loadStoreBytes]
  simpa [executeCertifiedInstruction, dynamicAtBaseLoadStoreImage] using
    dynamic_at_base_copies_load_bias memory planBase argsBase loadBias i
      fieldValue inside

end ProjectAssembly.ElfDynamicAtBaseLoadStore
