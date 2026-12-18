import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.ElfInterpreterPlanType

open ProjectAssembly.BootRangeBytes

/-- NASM bytes for CMP dword [RDI+24],ET_DYN; SETE AL; MOVZX EAX,AL; RET.
The caller supplies a successfully validated ELF64_LOAD_PLAN. -/
def typeGuardListing : List (List Nat) :=
  [[0x83, 0x7F, 0x18, 0x03, 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3]]

def typeGuardImage : List Nat := typeGuardListing.flatten

theorem certificate_matches :
    String.ofList (typeGuardListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfInterpreterPlanType.hex") := by
  decide +kernel

theorem window_length : typeGuardImage.length = 11 := by
  decide +kernel

/-- The linked map symbol binds this exact window to the production flat image. -/
structure Linked (kernel : List Nat) (guard : Nat) : Prop where
  guardBytes : (kernel.drop guard).take 11 = typeGuardImage

def readLE (memory : ByteMemory) (address width : Nat) : Nat :=
  (List.range width).foldl
    (fun acc index => acc + memory (address + index) * 256 ^ index) 0

/-- Abstract result of the certified CMP/SETE/MOVZX sequence. The x86
condition-code interpretation and execution of the linked bytes are trusted. -/
def executeTypeGuard (instruction : List Nat) (memory : ByteMemory)
    (planBase : Nat) : Nat :=
  if instruction = typeGuardImage then
    if readLE memory (planBase + 24) 4 = 3 then 1 else 0
  else 0

theorem et_dyn_returns_one (memory : ByteMemory) (planBase : Nat)
    (imageType : readLE memory (planBase + 24) 4 = 3) :
    executeTypeGuard typeGuardImage memory planBase = 1 := by
  simp [executeTypeGuard, imageType]

theorem non_et_dyn_returns_zero (memory : ByteMemory) (planBase : Nat)
    (imageType : readLE memory (planBase + 24) 4 ≠ 3) :
    executeTypeGuard typeGuardImage memory planBase = 0 := by
  simp [executeTypeGuard, imageType]

theorem linked_et_dyn_returns_one {kernel : List Nat} {guard : Nat}
    (linked : Linked kernel guard) (memory : ByteMemory) (planBase : Nat)
    (imageType : readLE memory (planBase + 24) 4 = 3) :
    executeTypeGuard ((kernel.drop guard).take 11) memory planBase = 1 := by
  rw [linked.guardBytes]
  exact et_dyn_returns_one memory planBase imageType

theorem linked_non_et_dyn_returns_zero {kernel : List Nat} {guard : Nat}
    (linked : Linked kernel guard) (memory : ByteMemory) (planBase : Nat)
    (imageType : readLE memory (planBase + 24) 4 ≠ 3) :
    executeTypeGuard ((kernel.drop guard).take 11) memory planBase = 0 := by
  rw [linked.guardBytes]
  exact non_et_dyn_returns_zero memory planBase imageType

end ProjectAssembly.ElfInterpreterPlanType
