import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.ElfDynamicAtBaseZero

open ProjectAssembly.BootRangeBytes

/-- NASM encoding of MOV qword [R13+64],0, which explicitly keeps the
dynamic-init exec argument's interpreter base unset until relocation and
interpreter-entry support is implemented. -/
def zeroStoreListing : List (List Nat) :=
  [[0x49, 0xC7, 0x45, 0x40, 0x00, 0x00, 0x00, 0x00]]

def zeroStoreImage : List Nat := zeroStoreListing.flatten

theorem certificate_matches :
    String.ofList (zeroStoreListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfDynamicAtBaseZero.hex") := by
  decide +kernel

theorem window_length : zeroStoreImage.length = 8 := by
  decide +kernel

/-- The linker-map symbol is bound by verify_artifacts.py to these exact
instruction bytes in the production flat kernel image. -/
structure Linked (kernel : List Nat) (atBaseZero : Nat) : Prop where
  storeBytes : (kernel.drop atBaseZero).take 8 = zeroStoreImage

/-- Abstract effect of MOV qword [R13+64],0. The trusted x86 interpretation
assumes R13 already points to the kernel-owned exec-argument record. -/
def executeAtBaseZero (memory : ByteMemory) (argsBase : Nat) : ByteMemory :=
  writeLE memory (argsBase + 64) 8 0

def executeCertifiedInstruction (instruction : List Nat)
    (memory : ByteMemory) (argsBase : Nat) : ByteMemory :=
  if instruction = zeroStoreImage then executeAtBaseZero memory argsBase else memory

theorem at_base_zero_clears_argument (memory : ByteMemory)
    (argsBase i : Nat) (inside : i < 8) :
    executeAtBaseZero memory argsBase (argsBase + 64 + i) = digit 0 i := by
  unfold executeAtBaseZero
  have lo : argsBase + 64 ≤ argsBase + 64 + i := by omega
  have hi : argsBase + 64 + i < argsBase + 64 + 8 := by omega
  rw [writeLE_inside memory (argsBase + 64) 8 0
    (argsBase + 64 + i) lo hi]
  simp

theorem linked_instruction_matches {kernel : List Nat} {atBaseZero : Nat}
    (linked : Linked kernel atBaseZero) :
    (kernel.drop atBaseZero).take 8 = zeroStoreImage :=
  linked.storeBytes

theorem linked_at_base_zero_clears_argument {kernel : List Nat}
    {atBaseZero : Nat} (linked : Linked kernel atBaseZero)
    (memory : ByteMemory) (argsBase i : Nat) (inside : i < 8) :
    executeCertifiedInstruction ((kernel.drop atBaseZero).take 8) memory argsBase
      (argsBase + 64 + i) = digit 0 i := by
  rw [linked.storeBytes]
  simpa [executeCertifiedInstruction, zeroStoreImage] using
    at_base_zero_clears_argument memory argsBase i inside

end ProjectAssembly.ElfDynamicAtBaseZero
