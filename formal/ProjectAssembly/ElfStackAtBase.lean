import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.ElfStackAtBase

open ProjectAssembly.BootRangeBytes

/-- NASM encoding of MOV RAX,[R13+64] followed by MOV [R14+104],RAX.
The first instruction loads ELF64_EXEC_ARGS.interp_base; the second writes
that value to the AT_BASE auxiliary-vector slot. -/
def atBaseLoadStoreListing : List (List Nat) :=
  [[0x49, 0x8B, 0x45, 0x40, 0x49, 0x89, 0x46, 0x68]]

def atBaseLoadStoreImage : List Nat := atBaseLoadStoreListing.flatten

theorem certificate_matches :
    String.ofList (atBaseLoadStoreListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfStackAtBase.hex") := by
  decide +kernel

theorem window_length : atBaseLoadStoreImage.length = 8 := by
  decide +kernel

/-- The linker-map symbol is bound by verify_artifacts.py to this exact
instruction window in the production flat kernel image. -/
structure Linked (kernel : List Nat) (atBase : Nat) : Prop where
  loadStoreBytes : (kernel.drop atBase).take 8 = atBaseLoadStoreImage

/-- Little-endian value read by the first MOV from the qword argument field. -/
def readLE (memory : ByteMemory) (address width : Nat) : Nat :=
  (List.range width).foldl
    (fun acc index => acc + memory (address + index) * 256 ^ index) 0

/-- Abstract effect of the two linked MOV instructions. The first reads the
caller-supplied interpreter load bias from ELF64_EXEC_ARGS.interp_base; the
second serializes it as the AT_BASE value. -/
def executeAtBaseLoadStore (memory : ByteMemory) (argsBase auxvBase : Nat) : ByteMemory :=
  writeLE memory (auxvBase + 104) 8 (readLE memory (argsBase + 64) 8)

/-- Trusted instruction interpretation: when the linked bytes match the
certificate, their specified effect is the read-then-write operation above.
The x86 decoder and hardware execution semantics remain trusted components. -/
def executeCertifiedInstruction (instruction : List Nat)
    (memory : ByteMemory) (argsBase auxvBase : Nat) : ByteMemory :=
  if instruction = atBaseLoadStoreImage then executeAtBaseLoadStore memory argsBase auxvBase else memory

theorem at_base_store_writes_argument (memory : ByteMemory)
    (argsBase auxvBase base i : Nat)
    (fieldValue : readLE memory (argsBase + 64) 8 = base)
    (inside : i < 8) :
    executeAtBaseLoadStore memory argsBase auxvBase (auxvBase + 104 + i) =
      digit base i := by
  unfold executeAtBaseLoadStore
  rw [fieldValue]
  have lo : auxvBase + 104 ≤ auxvBase + 104 + i := by omega
  have hi : auxvBase + 104 + i < auxvBase + 104 + 8 := by omega
  rw [writeLE_inside memory (auxvBase + 104) 8 base
    (auxvBase + 104 + i) lo hi]
  simp

theorem linked_instruction_matches {kernel : List Nat} {atBase : Nat}
    (linked : Linked kernel atBase) :
    (kernel.drop atBase).take 8 = atBaseLoadStoreImage :=
  linked.loadStoreBytes

theorem linked_at_base_store_writes_argument {kernel : List Nat} {atBase : Nat}
    (linked : Linked kernel atBase) (memory : ByteMemory)
    (argsBase auxvBase base i : Nat)
    (fieldValue : readLE memory (argsBase + 64) 8 = base)
    (inside : i < 8) :
    executeCertifiedInstruction ((kernel.drop atBase).take 8) memory argsBase auxvBase
      (auxvBase + 104 + i) = digit base i := by
  rw [linked.loadStoreBytes]
  simpa [executeCertifiedInstruction, atBaseLoadStoreImage] using
    at_base_store_writes_argument memory argsBase auxvBase base i fieldValue inside

end ProjectAssembly.ElfStackAtBase
