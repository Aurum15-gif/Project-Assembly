import ProjectAssembly.BootRangeBytes

namespace ProjectAssembly.ElfInterpreterPathCopy

open ProjectAssembly.BootRangeBytes

/-- CLD followed by REP MOVSB: clear DF and copy RCX bytes from RSI to RDI. -/
def interpreterPathCopyListing : List (List Nat) := [[0xFC, 0xF3, 0xA4]]

def interpreterPathCopyImage : List Nat := interpreterPathCopyListing.flatten

theorem certificate_matches :
    String.ofList (interpreterPathCopyListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfInterpreterPathCopy.hex") := by
  decide +kernel

theorem window_length : interpreterPathCopyImage.length = 3 := by
  decide +kernel

/-- Snapshot model for the byte range written by REP MOVSB. The production
caller supplies disjoint source/destination ranges in the ext4 image and
kernel-owned path buffer. -/
def copyRange (memory : ByteMemory) (source destination count : Nat) : ByteMemory :=
  fun address =>
    if destination ≤ address ∧ address < destination + count then
      memory (source + (address - destination))
    else memory address

structure Linked (kernel : List Nat) (copyAt : Nat) : Prop where
  bytes : (kernel.drop copyAt).take 3 = interpreterPathCopyImage

/-- Trusted x86 interpretation of the certified CLD/REP MOVSB window, given
RSI=source, RDI=destination and RCX=count. -/
def executeCertifiedCopy (instruction : List Nat) (memory : ByteMemory)
    (source destination count : Nat) : ByteMemory :=
  if instruction = interpreterPathCopyImage then copyRange memory source destination count else memory

theorem copyRange_writes (memory : ByteMemory) (source destination count index : Nat)
    (disjoint : destination + count ≤ source ∨ source + count ≤ destination)
    (inside : index < count) :
    copyRange memory source destination count (destination + index) =
      memory (source + index) := by
  have lower : destination ≤ destination + index := by omega
  have upper : destination + index < destination + count := by omega
  have offset : destination + index - destination = index := by omega
  simp [copyRange, lower, upper, offset]

theorem linked_copy_writes {kernel : List Nat} {copyAt : Nat}
    (linked : Linked kernel copyAt) (memory : ByteMemory)
    (source destination count index : Nat)
    (disjoint : destination + count ≤ source ∨ source + count ≤ destination)
    (inside : index < count) :
    executeCertifiedCopy ((kernel.drop copyAt).take 3) memory source destination count
      (destination + index) = memory (source + index) := by
  rw [linked.bytes]
  simpa [executeCertifiedCopy, interpreterPathCopyImage] using
    copyRange_writes memory source destination count index disjoint inside

end ProjectAssembly.ElfInterpreterPathCopy
