import ProjectAssembly.Ext4AssemblyRecordLength

namespace ProjectAssembly.Ext4

/-- Unsigned 8-bit CMP flags, for the ext4 file-type byte guard. -/
def x86Cmp8 (left right : Nat) : X86UnsignedCmp :=
  let lhs := left % 256
  let rhs := right % 256
  { carry := decide (lhs < rhs), zero := decide (lhs = rhs) }

theorem x86Ja_cmp8_eq (left right : Nat)
    (hLeft : left < 256) (hRight : right < 256) :
    x86Ja (x86Cmp8 left right) = decide (right < left) := by
  unfold x86Ja x86Cmp8
  simp only [Nat.mod_eq_of_lt hLeft, Nat.mod_eq_of_lt hRight]
  by_cases hBelow : left < right
  · have hNotAbove : ¬ right < left := by omega
    have hNotEqual : left ≠ right := by omega
    simp [hBelow, hNotAbove, hNotEqual]
  · by_cases hEqual : left = right
    · simp [hEqual]
    · have hAbove : right < left := by omega
      simp [hBelow, hEqual, hAbove]

/--
Boolean acceptance model for the two active-entry metadata guards:
CMP/JA rejects inode > inode_count, and byte CMP/JA rejects file_type > 7.
The zero-inode deleted-entry skip is a separate parser control-flow branch.
-/
def ext4ActiveMetadataMacroAccepts
    (inode inodeCount fileType : Nat) : Bool :=
  !(x86Ja (x86Cmp32 inode inodeCount)) &&
  !(x86Ja (x86Cmp8 fileType 7))

theorem ext4ActiveMetadataMacroAccepts_refines
    (inode inodeCount fileType : Nat)
    (hInode : inode < word32Modulus)
    (hInodeCount : inodeCount < word32Modulus)
    (hFileType : fileType < 256) :
    ext4ActiveMetadataMacroAccepts inode inodeCount fileType = true ↔
      inode ≤ inodeCount ∧ fileType ≤ 7 := by
  have hSeven : 7 < 256 := by omega
  have hInodeCmp :=
    x86Ja_cmp32_eq inode inodeCount hInode hInodeCount
  have hTypeCmp := x86Ja_cmp8_eq fileType 7 hFileType hSeven
  simp [ext4ActiveMetadataMacroAccepts, hInodeCmp, hTypeCmp,
    and_assoc, and_left_comm, and_comm]

end ProjectAssembly.Ext4
