import ProjectAssembly.Ext4ValidatorExec

namespace ProjectAssembly.Ext4.Validator

open ProjectAssembly.Ext4

/-- Read a checked little-endian dword from the directory snapshot. -/
def readHeaderDword (memory : HeaderMemory) (address : Nat) : Option Nat := do
  let b0 ← readHeaderByte memory address
  let b1 ← readHeaderByte memory ((address + 1) % word64Modulus)
  let b2 ← readHeaderByte memory ((address + 2) % word64Modulus)
  let b3 ← readHeaderByte memory ((address + 3) % word64Modulus)
  pure (b0 + 256 * b1 + 65536 * b2 + 16777216 * b3)

/-- A checked dword read agrees with the byte-level little-endian decoder. -/
theorem readHeaderDword_at_offset (memory : HeaderMemory) (offset : Nat)
    (hBound : offset + 4 ≤ memory.bytes.size)
    (hAddress : memory.base + offset + 3 < word64Modulus) :
    readHeaderDword memory (memory.base + offset) =
      some (readLE32 memory.bytes offset) := by
  have h0 : readHeaderByte memory (memory.base + offset) =
      some (byteAt memory.bytes offset) :=
    readHeaderByte_at_offset memory offset (by omega) (by omega)
  have h1 : readHeaderByte memory ((memory.base + offset + 1) % word64Modulus) =
      some (byteAt memory.bytes (offset + 1)) := by
    have heq : (memory.base + offset + 1) % word64Modulus =
        memory.base + (offset + 1) := by
      rw [Nat.mod_eq_of_lt (by omega : memory.base + offset + 1 < word64Modulus)]
      omega
    rw [heq]
    exact readHeaderByte_at_offset memory (offset + 1) (by omega) (by omega)
  have h2 : readHeaderByte memory ((memory.base + offset + 2) % word64Modulus) =
      some (byteAt memory.bytes (offset + 2)) := by
    have heq : (memory.base + offset + 2) % word64Modulus =
        memory.base + (offset + 2) := by
      rw [Nat.mod_eq_of_lt (by omega : memory.base + offset + 2 < word64Modulus)]
      omega
    rw [heq]
    exact readHeaderByte_at_offset memory (offset + 2) (by omega) (by omega)
  have h3 : readHeaderByte memory ((memory.base + offset + 3) % word64Modulus) =
      some (byteAt memory.bytes (offset + 3)) := by
    have heq : (memory.base + offset + 3) % word64Modulus =
        memory.base + (offset + 3) := by
      rw [Nat.mod_eq_of_lt hAddress]
      omega
    rw [heq]
    exact readHeaderByte_at_offset memory (offset + 3) (by omega) hAddress
  simp [readHeaderDword, h0, h1, h2, h3, readLE32]

/-- Scalar semantics added for the linked name-length and record-geometry path. -/
def executeValidatorScalar (op : Op) (state : GuardState) : Option GuardState :=
  match op with
  | .testR8d =>
      some { state with carry := false,
        zero := decide (state.r8 % word32Modulus = 0) }
  | .cmpR12d immediate =>
      let flags := x86Cmp32 state.r12 immediate.val
      some { state with carry := flags.carry, zero := flags.zero }
  | .testR12d immediate =>
      let result := and32 state.r12 immediate.val
      some { state with carry := false, zero := decide (result = 0) }
  | .cmpR12dEbx =>
      let flags := x86Cmp32 state.r12 state.rbx
      some { state with carry := flags.carry, zero := flags.zero }
  | .leaNameEnd =>
      some { state with rbx := (state.rax + 8) % word32Modulus }
  | .cmpEbxR12d =>
      let flags := x86Cmp32 state.rbx state.r12
      some { state with carry := flags.carry, zero := flags.zero }
  | other => executeGuardScalar other state

/--
Execute one linked validator instruction with an explicit checked directory
snapshot. Memory operands fail closed when any byte is outside the snapshot.
All other supported instructions use the same scalar and branch semantics
as the earlier linked execution slices.
-/
def executeValidatorAt (memory : HeaderMemory) (pc : Nat) (state : GuardState) :
    Option (Nat × GuardState) :=
  match fetch pc with
  | none => none
  | some line =>
      match line.op with
      | .loadNameLen | .loadRecLen =>
          executeHeaderLoadAt memory pc state
      | .cmpType immediate =>
          (readHeaderByte memory ((state.r11 + 7) % word64Modulus)).map
            fun value =>
              let flags := x86Cmp32 value immediate.val
              (line.after, { state with carry := flags.carry, zero := flags.zero })
      | .cmpInodeZero =>
          (readHeaderDword memory (state.r11 % word64Modulus)).map
            fun value =>
              let flags := x86Cmp32 value 0
              (line.after, { state with carry := flags.carry, zero := flags.zero })
      | .cmpTail immediate =>
          (readHeaderDword memory ((state.r11 + 4) % word64Modulus)).map
            fun value =>
              let flags := x86Cmp32 value immediate.val
              (line.after, { state with carry := flags.carry, zero := flags.zero })
      | .jcc condition _ target =>
          some (if guardBranchTaken condition state then target else line.after, state)
      | op =>
          (executeValidatorScalar op state).map fun next => (line.after, next)

/-- Run the linked legacy/FILETYPE name-length decoder up to rec_len or .bad. -/
def nameLengthDecoderExecution (memory : HeaderMemory) (state : GuardState) :
    Option (Nat × GuardState) := do
  let (pc, state) ← executeValidatorAt memory 0x89 state
  let (pc, state) ← executeValidatorAt memory pc state
  let (pc, state) ← executeValidatorAt memory pc state
  if pc = 0xaf then
    some (pc, state)
  else do
    let (pc, state) ← executeValidatorAt memory pc state
    let (pc, state) ← executeValidatorAt memory pc state
    if pc = 0xaf then
      some (pc, state)
    else do
      let (pc, state) ← executeValidatorAt memory pc state
      let (pc, state) ← executeValidatorAt memory pc state
      if pc = 0x104 then
        some (pc, state)
      else do
        let (pc, state) ← executeValidatorAt memory pc state
        let (pc, state) ← executeValidatorAt memory pc state
        if pc = 0x104 then
          some (pc, state)
        else do
          let (pc, state) ← executeValidatorAt memory pc state
          executeValidatorAt memory pc state

/-- Run the linked record-length geometry macro up to .name or .bad. -/
def recordLengthExecution (memory : HeaderMemory) (state : GuardState) :
    Option (Nat × GuardState) := do
  let (pc, state) ← executeValidatorAt memory 0xaf state
  let (pc, state) ← executeValidatorAt memory pc state
  let (pc, state) ← executeValidatorAt memory pc state
  if pc = 0x104 then
    some (pc, state)
  else do
    let (pc, state) ← executeValidatorAt memory pc state
    let (pc, state) ← executeValidatorAt memory pc state
    if pc = 0x104 then
      some (pc, state)
    else do
      let (pc, state) ← executeValidatorAt memory pc state
      let (pc, state) ← executeValidatorAt memory pc state
      if pc = 0x104 then
        some (pc, state)
      else do
        let (pc, state) ← executeValidatorAt memory pc state
        let (pc, state) ← executeValidatorAt memory pc state
        executeValidatorAt memory pc state

/-- The legacy decoder's only accepted nonzero high-byte case is the checksum tail. -/
def legacyNameLengthAccepted (bytes : Ext4Bytes) (offset remaining : Nat) : Bool :=
  byteAt bytes (offset + 7) == 0 ||
    legacyChecksumTail bytes offset remaining

theorem legacyNameLengthAccepted_iff (bytes : Ext4Bytes) (offset remaining : Nat) :
    legacyNameLengthAccepted bytes offset remaining = true ↔
      recordNameLength bytes offset false remaining ≤ 255 := by
  unfold legacyNameLengthAccepted recordNameLength
  by_cases hHigh : byteAt bytes (offset + 7) = 0
  · have hTail : legacyChecksumTail bytes offset remaining = false := by
      simp [legacyChecksumTail, hHigh]
    simp [hHigh, hTail, byteAt_lt_256]
  · by_cases hTail : legacyChecksumTail bytes offset remaining = true
    · simp [hHigh, hTail]
    · have hHighPositive : 0 < byteAt bytes (offset + 7) := by omega
      simp [hHigh, hTail]
      have hLow := byteAt_lt_256 bytes (offset + 6)
      omega

theorem fetch_test_filetype :
    fetch 0x8e = some ⟨0x8e, .testR8d⟩ := by decide +kernel

theorem fetch_jnz_filetype :
    fetch 0x91 = some ⟨0x91, .jcc .notEqual .short 0xaf⟩ := by decide +kernel

theorem fetch_cmp_filetype_byte :
    fetch 0x93 = some ⟨0x93, .cmpType 0⟩ := by decide +kernel

theorem fetch_je_filetype_byte :
    fetch 0x98 = some ⟨0x98, .jcc .equal .short 0xaf⟩ := by decide +kernel

theorem fetch_cmp_inode_zero :
    fetch 0x9a = some ⟨0x9a, .cmpInodeZero⟩ := by decide +kernel

theorem fetch_jne_inode_zero :
    fetch 0x9e = some ⟨0x9e, .jcc .notEqual .short 0x104⟩ := by decide +kernel

theorem fetch_cmp_checksum_tail :
    fetch 0xa0 = some ⟨0xa0, .cmpTail 0xDE00000C⟩ := by decide +kernel

theorem fetch_jne_checksum_tail :
    fetch 0xa8 = some ⟨0xa8, .jcc .notEqual .short 0x104⟩ := by decide +kernel

theorem fetch_cmp_remaining_12 :
    fetch 0xaa = some ⟨0xaa, .cmpEbx 12⟩ := by decide +kernel

theorem fetch_jne_remaining_12 :
    fetch 0xad = some ⟨0xad, .jcc .notEqual .short 0x104⟩ := by decide +kernel

theorem fetch_cmp_rec_len_minimum :
    fetch 0xb4 = some ⟨0xb4, .cmpR12d 8⟩ := by decide +kernel

theorem fetch_jb_rec_len_minimum :
    fetch 0xb8 = some ⟨0xb8, .jcc .below .short 0x104⟩ := by decide +kernel

theorem fetch_test_rec_len_alignment :
    fetch 0xba = some ⟨0xba, .testR12d 3⟩ := by decide +kernel

theorem fetch_jnz_rec_len_alignment :
    fetch 0xc1 = some ⟨0xc1, .jcc .notEqual .short 0x104⟩ := by decide +kernel

theorem fetch_cmp_rec_len_remaining :
    fetch 0xc3 = some ⟨0xc3, .cmpR12dEbx⟩ := by decide +kernel

theorem fetch_ja_rec_len_remaining :
    fetch 0xc6 = some ⟨0xc6, .jcc .above .short 0x104⟩ := by decide +kernel

theorem fetch_lea_name_end :
    fetch 0xc8 = some ⟨0xc8, .leaNameEnd⟩ := by decide +kernel

theorem fetch_cmp_name_end_rec_len :
    fetch 0xcb = some ⟨0xcb, .cmpEbxR12d⟩ := by decide +kernel

theorem fetch_ja_name_end_rec_len :
    fetch 0xce = some ⟨0xce, .jcc .above .short 0x104⟩ := by decide +kernel

/-- Every decoder and record-geometry instruction is certified against the linked image. -/
theorem linked_fetch_name_decoder_and_record_geometry {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) :
    (kernel.drop (base + 0x8e)).take 3 = (⟨0x8e, .testR8d⟩ : Line).bytes ∧
    (kernel.drop (base + 0x91)).take 2 =
      (⟨0x91, .jcc .notEqual .short 0xaf⟩ : Line).bytes ∧
    (kernel.drop (base + 0x93)).take 5 = (⟨0x93, .cmpType 0⟩ : Line).bytes ∧
    (kernel.drop (base + 0x98)).take 2 =
      (⟨0x98, .jcc .equal .short 0xaf⟩ : Line).bytes ∧
    (kernel.drop (base + 0x9a)).take 4 = (⟨0x9a, .cmpInodeZero⟩ : Line).bytes ∧
    (kernel.drop (base + 0x9e)).take 2 =
      (⟨0x9e, .jcc .notEqual .short 0x104⟩ : Line).bytes ∧
    (kernel.drop (base + 0xa0)).take 8 =
      (⟨0xa0, .cmpTail 0xDE00000C⟩ : Line).bytes ∧
    (kernel.drop (base + 0xa8)).take 2 =
      (⟨0xa8, .jcc .notEqual .short 0x104⟩ : Line).bytes ∧
    (kernel.drop (base + 0xaa)).take 3 = (⟨0xaa, .cmpEbx 12⟩ : Line).bytes ∧
    (kernel.drop (base + 0xad)).take 2 =
      (⟨0xad, .jcc .notEqual .short 0x104⟩ : Line).bytes ∧
    (kernel.drop (base + 0xb4)).take 4 = (⟨0xb4, .cmpR12d 8⟩ : Line).bytes ∧
    (kernel.drop (base + 0xb8)).take 2 =
      (⟨0xb8, .jcc .below .short 0x104⟩ : Line).bytes ∧
    (kernel.drop (base + 0xba)).take 7 = (⟨0xba, .testR12d 3⟩ : Line).bytes ∧
    (kernel.drop (base + 0xc1)).take 2 =
      (⟨0xc1, .jcc .notEqual .short 0x104⟩ : Line).bytes ∧
    (kernel.drop (base + 0xc3)).take 3 = (⟨0xc3, .cmpR12dEbx⟩ : Line).bytes ∧
    (kernel.drop (base + 0xc6)).take 2 =
      (⟨0xc6, .jcc .above .short 0x104⟩ : Line).bytes ∧
    (kernel.drop (base + 0xc8)).take 3 = (⟨0xc8, .leaNameEnd⟩ : Line).bytes ∧
    (kernel.drop (base + 0xcb)).take 3 = (⟨0xcb, .cmpEbxR12d⟩ : Line).bytes ∧
    (kernel.drop (base + 0xce)).take 2 =
      (⟨0xce, .jcc .above .short 0x104⟩ : Line).bytes := by
  exact ⟨linked_fetch linked fetch_test_filetype,
    linked_fetch linked fetch_jnz_filetype,
    linked_fetch linked fetch_cmp_filetype_byte,
    linked_fetch linked fetch_je_filetype_byte,
    linked_fetch linked fetch_cmp_inode_zero,
    linked_fetch linked fetch_jne_inode_zero,
    linked_fetch linked fetch_cmp_checksum_tail,
    linked_fetch linked fetch_jne_checksum_tail,
    linked_fetch linked fetch_cmp_remaining_12,
    linked_fetch linked fetch_jne_remaining_12,
    linked_fetch linked fetch_cmp_rec_len_minimum,
    linked_fetch linked fetch_jb_rec_len_minimum,
    linked_fetch linked fetch_test_rec_len_alignment,
    linked_fetch linked fetch_jnz_rec_len_alignment,
    linked_fetch linked fetch_cmp_rec_len_remaining,
    linked_fetch linked fetch_ja_rec_len_remaining,
    linked_fetch linked fetch_lea_name_end,
    linked_fetch linked fetch_cmp_name_end_rec_len,
    linked_fetch linked fetch_ja_name_end_rec_len⟩

end ProjectAssembly.Ext4.Validator
