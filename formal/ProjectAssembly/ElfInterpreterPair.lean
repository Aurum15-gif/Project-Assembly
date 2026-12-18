import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.ElfInterpreterPair

/-- CMP image_type,ET_DYN; CMP interpreter_size,0; checked segment sum;
CMP against the three-reserve limit; return one or zero. -/
def pairGuardListing : List (List Nat) :=
  [[0x83, 0x7E, 0x18, 0x03, 0x75, 0x1A,
    0x48, 0x83, 0x7E, 0x30, 0x00, 0x75, 0x13,
    0x8B, 0x47, 0x10, 0x03, 0x46, 0x10, 0x72, 0x0B,
    0x83, 0xF8, 0x0D, 0x77, 0x06, 0xB8, 0x01, 0x00,
    0x00, 0x00, 0xC3, 0x31, 0xC0, 0xC3]]

def pairGuardImage : List Nat := pairGuardListing.flatten

theorem certificate_matches :
    String.ofList (pairGuardListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfInterpreterPair.hex") := by
  decide +kernel

theorem window_length : pairGuardImage.length = 35 := by
  decide +kernel

def accepts (imageType interpreterSize mainSegments interpreterSegments : Nat) : Prop :=
  imageType = 3 ∧ interpreterSize = 0 ∧ mainSegments + interpreterSegments ≤ 13

/-- Trusted x86 interpretation of the linked guard. The parser bounds each
individual PT_LOAD count to sixteen, so the 32-bit addition cannot carry. -/
def executePairGuard (instruction : List Nat) (imageType interpreterSize
    mainSegments interpreterSegments : Nat) : Nat :=
  if instruction = pairGuardImage then
    if mainSegments + interpreterSegments < 2 ^ 32 ∧ imageType = 3 ∧
        interpreterSize = 0 ∧ mainSegments + interpreterSegments ≤ 13 then 1 else 0
  else 0

theorem accepts_iff (imageType interpreterSize mainSegments interpreterSegments : Nat)
    (mainBound : mainSegments ≤ 16) (interpreterBound : interpreterSegments ≤ 16) :
    executePairGuard pairGuardImage imageType interpreterSize mainSegments interpreterSegments = 1
      ↔ accepts imageType interpreterSize mainSegments interpreterSegments := by
  have noCarry : mainSegments + interpreterSegments < 2 ^ 32 := by omega
  simp [executePairGuard, accepts, noCarry]

structure Linked (kernel : List Nat) (guard : Nat) : Prop where
  guardBytes : (kernel.drop guard).take 35 = pairGuardImage

theorem linked_accepts_iff {kernel : List Nat} {guard : Nat}
    (linked : Linked kernel guard) (imageType interpreterSize mainSegments interpreterSegments : Nat)
    (mainBound : mainSegments ≤ 16) (interpreterBound : interpreterSegments ≤ 16) :
    executePairGuard ((kernel.drop guard).take 35) imageType interpreterSize mainSegments interpreterSegments = 1
      ↔ accepts imageType interpreterSize mainSegments interpreterSegments := by
  rw [linked.guardBytes]
  exact accepts_iff imageType interpreterSize mainSegments interpreterSegments mainBound interpreterBound

end ProjectAssembly.ElfInterpreterPair
