import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.ElfStackAtBase

open ProjectAssembly.BootRangeBytes

/-- NASM encoding of `mov qword [r14 + 104], 0`, the AT_BASE value
slot in the Linux initial auxiliary vector. -/
def atBaseStoreListing : List (List Nat) :=
  [[0x49, 0xC7, 0x46, 0x68, 0x00, 0x00, 0x00, 0x00]]

def atBaseStoreImage : List Nat := atBaseStoreListing.flatten

theorem certificate_matches :
    String.ofList (atBaseStoreListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfStackAtBase.hex") := by
  decide +kernel

theorem window_length : atBaseStoreImage.length = 8 := by
  decide +kernel

/-- The linker-map symbol is bound by verify_artifacts.py to this exact
instruction window in the production flat kernel image. -/
structure Linked (kernel : List Nat) (atBase : Nat) : Prop where
  storeBytes : (kernel.drop atBase).take 8 = atBaseStoreImage

/-- The instruction's specified memory effect, with the effective address
computed from the incoming R14 value. Mapping, permissions and execution
reachability remain explicit external obligations. -/
def executeAtBaseStore (memory : ByteMemory) (r14 : Nat) : ByteMemory :=
  writeLE memory (r14 + 104) 8 0

theorem at_base_store_writes_zero (memory : ByteMemory) (r14 i : Nat)
    (inside : i < 8) :
    executeAtBaseStore memory r14 (r14 + 104 + i) = 0 := by
  unfold executeAtBaseStore
  rw [writeLE_inside memory (r14 + 104) 8 0 (r14 + 104 + i)
    (by omega) (by omega)]
  simp [digit]

/-- Trusted x86 instruction interpretation for the one certified opcode:
when the linked byte window is exactly the MOV-immediate encoding above,
its memory effect is the eight-byte zero store at R14+104. The ISA decoder
and hardware execution semantics are not proved by this project theorem. -/
def executeCertifiedInstruction (instruction : List Nat)
    (memory : ByteMemory) (r14 : Nat) : ByteMemory :=
  if instruction = atBaseStoreImage then executeAtBaseStore memory r14 else memory

theorem linked_instruction_matches {kernel : List Nat} {atBase : Nat}
    (linked : Linked kernel atBase) :
    (kernel.drop atBase).take 8 = atBaseStoreImage :=
  linked.storeBytes

theorem linked_at_base_store_writes_zero {kernel : List Nat} {atBase : Nat}
    (linked : Linked kernel atBase) (memory : ByteMemory) (r14 i : Nat)
    (inside : i < 8) :
    executeCertifiedInstruction ((kernel.drop atBase).take 8) memory r14
      (r14 + 104 + i) = 0 := by
  rw [linked.storeBytes]
  simpa [executeCertifiedInstruction, atBaseStoreImage] using
    at_base_store_writes_zero memory r14 i inside

end ProjectAssembly.ElfStackAtBase
