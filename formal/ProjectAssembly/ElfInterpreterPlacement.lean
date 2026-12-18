import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.ElfInterpreterPlacement

/-- Linked NASM instruction: ADD RAX,R12, where R12 is the validated
nonnegative relocation delta and RAX is the interpreter entry address. -/
def addListing : List (List Nat) := [[0x4C, 0x01, 0xE0]]
def addImage : List Nat := addListing.flatten

theorem certificate_matches :
    String.ofList (addListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfInterpreterPlacement.hex") := by
  decide +kernel

theorem window_length : addImage.length = 3 := by
  decide +kernel

/-- Trusted x86 ADD model: the low word is retained and CF records overflow. -/
def executeAdd64 (instruction : List Nat) (entry delta : Nat) : Nat × Bool :=
  if instruction = addImage then
    ((entry + delta) % 2 ^ 64, 2 ^ 64 ≤ entry + delta)
  else (entry, false)

theorem add_exact_without_carry (entry delta : Nat)
    (bounded : entry + delta < 2 ^ 64) :
    executeAdd64 addImage entry delta = (entry + delta, false) := by
  have noCarry : ¬ 2 ^ 64 ≤ entry + delta := Nat.not_le_of_gt bounded
  simp [executeAdd64, addImage, addListing, Nat.mod_eq_of_lt bounded, noCarry]

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 3 = addImage

theorem linked_add_exact_without_carry {kernel : List Nat} {offset : Nat}
    (linked : Linked kernel offset) (entry delta : Nat)
    (bounded : entry + delta < 2 ^ 64) :
    executeAdd64 ((kernel.drop offset).take 3) entry delta =
      (entry + delta, false) := by
  rw [linked.bytes]
  exact add_exact_without_carry entry delta bounded

end ProjectAssembly.ElfInterpreterPlacement
