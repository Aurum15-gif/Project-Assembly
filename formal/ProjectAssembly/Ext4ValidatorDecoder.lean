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
      some { state with
        carry := false
        zero := decide (state.r8 % word32Modulus = 0) }
  | .cmpR12d immediate =>
      let flags := x86Cmp32 state.r12 immediate.val
      some { state with
        carry := flags.carry
        zero := flags.zero }
  | .testR12d immediate =>
      let result := and32 state.r12 immediate.val
      some { state with
        carry := false
        zero := decide (result = 0) }
  | .cmpR12dEbx =>
      let flags := x86Cmp32 state.r12 state.rbx
      some { state with
        carry := flags.carry
        zero := flags.zero }
  | .leaNameEnd =>
      some { state with rbx := (state.rax + 8) % word32Modulus }
  | .cmpEbxR12d =>
      let flags := x86Cmp32 state.rbx state.r12
      some { state with
        carry := flags.carry
        zero := flags.zero }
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
              (line.after, { state with
                carry := flags.carry
                zero := flags.zero })
      | .cmpInodeZero =>
          (readHeaderDword memory (state.r11 % word64Modulus)).map
            fun value =>
              let flags := x86Cmp32 value 0
              (line.after, { state with
                carry := flags.carry
                zero := flags.zero })
      | .cmpTail immediate =>
          (readHeaderDword memory ((state.r11 + 4) % word64Modulus)).map
            fun value =>
              let flags := x86Cmp32 value immediate.val
              (line.after, { state with
                carry := flags.carry
                zero := flags.zero })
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

/-- Execute the record-length guards after the linked rec_len MOVZX. -/
def recordLengthGeometryExecution (memory : HeaderMemory) (state : GuardState) :
    Option (Nat × GuardState) := do
  let (pc, state) ← executeValidatorAt memory 0xb4 state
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

/-- Load rec_len, then execute the linked record-length geometry guards. -/
def recordLengthExecution (memory : HeaderMemory) (state : GuardState) :
    Option (Nat × GuardState) := do
  let (pc, loaded) ← executeValidatorAt memory 0xaf state
  if pc = 0xb4 then
    recordLengthGeometryExecution memory loaded
  else
    none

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
    have hLow := byteAt_lt_256 bytes (offset + 6)
    simp [hHigh, hTail]
    omega
  · by_cases hTail : legacyChecksumTail bytes offset remaining = true
    · simp [hTail]
    · have hHighPositive : 0 < byteAt bytes (offset + 7) := by omega
      have hHighBound := byteAt_lt_256 bytes (offset + 7)
      have hLowBound := byteAt_lt_256 bytes (offset + 6)
      simp [hHigh, hTail]
      omega

/-- The dword checksum-tail marker has the exact ext4 little-endian fields. -/

@[simp] theorem lineAfter_cmp_checksum_tail :
    (⟨0xa0, .cmpTail 0xDE00000C⟩ : Line).after = 0xa8 := by decide +kernel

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


@[simp] theorem lineAfter_cmp_remaining_12 :
    (⟨0xaa, .cmpEbx 12⟩ : Line).after = 0xad := by decide +kernel

@[simp] theorem lineAfter_cmp_rec_len_minimum :
    (⟨0xb4, .cmpR12d 8⟩ : Line).after = 0xb8 := by decide +kernel

@[simp] theorem lineAfter_test_rec_len_alignment :
    (⟨0xba, .testR12d 3⟩ : Line).after = 0xc1 := by decide +kernel

@[simp] theorem executeValidatorAt_test_filetype (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0x8e state =
      some (0x91, { state with
        carry := false
        zero := decide (state.r8 % word32Modulus = 0) }) := by
  simp [executeValidatorAt, executeValidatorScalar, fetch_test_filetype,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeValidatorAt_jnz_filetype (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0x91 state =
      some (if !state.zero then 0xaf else 0x93, state) := by
  simp [executeValidatorAt, fetch_jnz_filetype, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

@[simp] theorem executeValidatorAt_cmp_filetype_byte (memory : HeaderMemory)
    (state : GuardState) (value : Nat)
    (hRead : readHeaderByte memory ((state.r11 + 7) % word64Modulus) = some value) :
    executeValidatorAt memory 0x93 state =
      some (0x98, { state with
        carry := (x86Cmp32 value 0).carry
        zero := (x86Cmp32 value 0).zero }) := by
  simp [executeValidatorAt, fetch_cmp_filetype_byte, hRead,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeValidatorAt_je_filetype_byte (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0x98 state =
      some (if state.zero then 0xaf else 0x9a, state) := by
  simp [executeValidatorAt, fetch_je_filetype_byte, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

@[simp] theorem executeValidatorAt_cmp_inode_zero (memory : HeaderMemory)
    (state : GuardState) (value : Nat)
    (hRead : readHeaderDword memory (state.r11 % word64Modulus) = some value) :
    executeValidatorAt memory 0x9a state =
      some (0x9e, { state with
        carry := (x86Cmp32 value 0).carry
        zero := (x86Cmp32 value 0).zero }) := by
  simp [executeValidatorAt, fetch_cmp_inode_zero, hRead,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeValidatorAt_jne_inode_zero (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0x9e state =
      some (if !state.zero then 0x104 else 0xa0, state) := by
  simp [executeValidatorAt, fetch_jne_inode_zero, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

@[simp] theorem executeValidatorAt_cmp_checksum_tail (memory : HeaderMemory)
    (state : GuardState) (value : Nat)
    (hRead : readHeaderDword memory ((state.r11 + 4) % word64Modulus) = some value) :
    executeValidatorAt memory 0xa0 state =
      some (0xa8, { state with
        carry := (x86Cmp32 value ((0xDE00000C : Fin 4294967296).val)).carry
        zero := (x86Cmp32 value 0xDE00000C).zero }) := by
  simp [executeValidatorAt, fetch_cmp_checksum_tail, hRead,
    lineAfter_cmp_checksum_tail]

@[simp] theorem executeValidatorAt_jne_checksum_tail (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xa8 state =
      some (if !state.zero then 0x104 else 0xaa, state) := by
  simp [executeValidatorAt, fetch_jne_checksum_tail, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

@[simp] theorem executeValidatorAt_cmp_remaining_12 (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xaa state =
      some (0xad, { state with
        carry := (x86Cmp32 state.rbx ((12 : Fin 128).val)).carry
        zero := (x86Cmp32 state.rbx 12).zero }) := by
  simp [executeValidatorAt, executeValidatorScalar, fetch_cmp_remaining_12,
    executeGuardScalar, lineAfter_cmp_remaining_12]

@[simp] theorem executeValidatorAt_jne_remaining_12 (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xad state =
      some (if !state.zero then 0x104 else 0xaf, state) := by
  simp [executeValidatorAt, fetch_jne_remaining_12, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

@[simp] theorem executeValidatorAt_cmp_rec_len_minimum (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xb4 state =
      some (0xb8, { state with
        carry := (x86Cmp32 state.r12 ((8 : Fin 128).val)).carry
        zero := (x86Cmp32 state.r12 8).zero }) := by
  simp [executeValidatorAt, executeValidatorScalar, fetch_cmp_rec_len_minimum,
    lineAfter_cmp_rec_len_minimum]

@[simp] theorem executeValidatorAt_jb_rec_len_minimum (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xb8 state =
      some (if state.carry then 0x104 else 0xba, state) := by
  simp [executeValidatorAt, fetch_jb_rec_len_minimum, guardBranchTaken,
    x86Jb, Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

@[simp] theorem executeValidatorAt_test_rec_len_alignment (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xba state =
      some (0xc1, { state with
        carry := false
        zero := decide (and32 state.r12 ((3 : Fin 4294967296).val) = 0) }) := by
  simp [executeValidatorAt, executeValidatorScalar, fetch_test_rec_len_alignment,
    lineAfter_test_rec_len_alignment]

@[simp] theorem executeValidatorAt_jnz_rec_len_alignment (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xc1 state =
      some (if !state.zero then 0x104 else 0xc3, state) := by
  simp [executeValidatorAt, fetch_jnz_rec_len_alignment, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

@[simp] theorem executeValidatorAt_cmp_rec_len_remaining (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xc3 state =
      some (0xc6, { state with
        carry := (x86Cmp32 state.r12 state.rbx).carry
        zero := (x86Cmp32 state.r12 state.rbx).zero }) := by
  simp [executeValidatorAt, executeValidatorScalar, fetch_cmp_rec_len_remaining,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeValidatorAt_ja_rec_len_remaining (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xc6 state =
      some (if x86Ja { carry := state.carry, zero := state.zero }
        then 0x104 else 0xc8, state) := by
  simp [executeValidatorAt, fetch_ja_rec_len_remaining, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

@[simp] theorem executeValidatorAt_lea_name_end (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xc8 state =
      some (0xcb, { state with rbx := (state.rax + 8) % word32Modulus }) := by
  simp [executeValidatorAt, executeValidatorScalar, fetch_lea_name_end,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeValidatorAt_cmp_name_end_rec_len (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xcb state =
      some (0xce, { state with
        carry := (x86Cmp32 state.rbx state.r12).carry
        zero := (x86Cmp32 state.rbx state.r12).zero }) := by
  simp [executeValidatorAt, executeValidatorScalar, fetch_cmp_name_end_rec_len,
    Line.after, Line.bytes, Op.encode]

@[simp] theorem executeValidatorAt_ja_name_end_rec_len (memory : HeaderMemory)
    (state : GuardState) :
    executeValidatorAt memory 0xce state =
      some (if x86Ja { carry := state.carry, zero := state.zero }
        then 0x104 else 0xd0, state) := by
  simp [executeValidatorAt, fetch_ja_name_end_rec_len, guardBranchTaken,
    Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

theorem checksumTailDword_fields (bytes : Ext4Bytes) (offset : Nat)
    (h : readLE32 bytes (offset + 4) = 0xDE00000C) :
    readLE16 bytes (offset + 4) = 12 ∧
    byteAt bytes (offset + 6) = 0 ∧
    byteAt bytes (offset + 7) = 0xDE := by
  have h4 := byteAt_lt_256 bytes (offset + 4)
  have h5 := byteAt_lt_256 bytes (offset + 5)
  have h6 := byteAt_lt_256 bytes (offset + 6)
  have h7 := byteAt_lt_256 bytes (offset + 7)
  have hIndex1 : offset + 4 + 1 = offset + 5 := by omega
  have hIndex2 : offset + 4 + 2 = offset + 6 := by omega
  have hIndex3 : offset + 4 + 3 = offset + 7 := by omega
  unfold readLE32 at h
  rw [hIndex1, hIndex2, hIndex3] at h
  constructor
  · unfold readLE16
    rw [hIndex1]
    omega
  · constructor <;> omega

/-- The assembly's legacy checksum-tail checks imply the byte-level exception. -/
theorem legacyChecksumTail_of_machine_checks (bytes : Ext4Bytes)
    (offset remaining : Nat)
    (hInode : readLE32 bytes offset = 0)
    (hTail : readLE32 bytes (offset + 4) = 0xDE00000C)
    (hRemaining : remaining = 12) :
    legacyChecksumTail bytes offset remaining = true := by
  have hFields := checksumTailDword_fields bytes offset hTail
  simp [legacyChecksumTail, hInode, hRemaining, hFields.1,
    hFields.2.1, hFields.2.2]


/-- The legacy checksum-tail predicate implies the exact machine dword marker. -/
theorem legacyChecksumTail_implies_dword (bytes : Ext4Bytes)
    (offset remaining : Nat)
    (h : legacyChecksumTail bytes offset remaining = true) :
    readLE32 bytes (offset + 4) = 0xDE00000C := by
  have hFields := h
  simp only [legacyChecksumTail, Bool.and_eq_true, beq_iff_eq] at hFields
  rcases hFields with ⟨⟨⟨⟨_, hRecLen⟩, hLow⟩, hHigh⟩, _⟩
  have h4 := byteAt_lt_256 bytes (offset + 4)
  have h5 := byteAt_lt_256 bytes (offset + 5)
  have h6 := byteAt_lt_256 bytes (offset + 6)
  have h7 := byteAt_lt_256 bytes (offset + 7)
  have hIndex1 : offset + 4 + 1 = offset + 5 := by omega
  have hIndex2 : offset + 4 + 2 = offset + 6 := by omega
  have hIndex3 : offset + 4 + 3 = offset + 7 := by omega
  unfold readLE16 at hRecLen
  rw [hIndex1] at hRecLen
  unfold readLE32
  rw [hIndex1, hIndex2, hIndex3]
  omega

/-- The checksum-tail predicate exposes the exact inode, dword, and span checks. -/
theorem legacyChecksumTail_machine_facts (bytes : Ext4Bytes)
    (offset remaining : Nat)
    (h : legacyChecksumTail bytes offset remaining = true) :
    readLE32 bytes offset = 0 ∧
    readLE32 bytes (offset + 4) = 0xDE00000C ∧ remaining = 12 := by
  have hFields := h
  simp only [legacyChecksumTail, Bool.and_eq_true, beq_iff_eq] at hFields
  rcases hFields with ⟨⟨⟨⟨hInode, _⟩, _⟩, _⟩, hRemaining⟩
  exact ⟨hInode, legacyChecksumTail_implies_dword bytes offset remaining h, hRemaining⟩

/-- An accepted legacy decode returns the low name-length byte. -/
theorem legacyNameLengthAccepted_value (bytes : Ext4Bytes)
    (offset remaining : Nat)
    (hAccepted : legacyNameLengthAccepted bytes offset remaining = true) :
    recordNameLength bytes offset false remaining = byteAt bytes (offset + 6) := by
  unfold legacyNameLengthAccepted at hAccepted
  unfold recordNameLength
  by_cases hHigh : byteAt bytes (offset + 7) = 0
  · simp [hHigh, legacyChecksumTail]
  · have hTail : legacyChecksumTail bytes offset remaining = true := by
      simp [hHigh] at hAccepted
      exact hAccepted
    have hFields := hTail
    simp only [legacyChecksumTail, Bool.and_eq_true, beq_iff_eq] at hFields
    rcases hFields with ⟨⟨⟨⟨_, _⟩, hLow⟩, _⟩, _⟩
    simp [hTail, hLow]

/-- The linked CMP/Jcc name decoder returns the low byte and the exact .done/.bad PC. -/
theorem nameLengthDecoderExecution_pair_refines
    (memory : HeaderMemory) (state : GuardState) (offset remaining : Nat)
    (hPointer : state.r11 = memory.base + offset)
    (hHeader : offset + 8 ≤ memory.bytes.size)
    (hEnd : memory.base + memory.bytes.size < word64Modulus)
    (hFlag : state.r8 % word32Modulus = 0 ∨
      state.r8 % word32Modulus = 1)
    (hRemaining : state.rbx = remaining)
    (hRemainingBound : remaining < word32Modulus) :
    (nameLengthDecoderExecution memory state).map
      (fun result => (result.1, result.2.rax)) =
        some (if state.r8 % word32Modulus = 1 ∨
          legacyNameLengthAccepted memory.bytes offset remaining
          then (0xaf, byteAt memory.bytes (offset + 6))
          else (0x104, byteAt memory.bytes (offset + 6))) := by
  have hAddress6 : memory.base + offset + 6 < word64Modulus := by omega
  have hAddress7 : memory.base + offset + 7 < word64Modulus := by omega
  have hAddress4 : memory.base + offset + 4 + 3 < word64Modulus := by omega
  have hEffective6 : (state.r11 + 6) % word64Modulus =
      memory.base + (offset + 6) := by
    calc
      (state.r11 + 6) % word64Modulus =
          (memory.base + offset + 6) % word64Modulus := by rw [hPointer]
      _ = memory.base + offset + 6 := Nat.mod_eq_of_lt (by omega)
      _ = memory.base + (offset + 6) := by omega
  have hEffective7 : (state.r11 + 7) % word64Modulus =
      memory.base + (offset + 7) := by
    calc
      (state.r11 + 7) % word64Modulus =
          (memory.base + offset + 7) % word64Modulus := by rw [hPointer]
      _ = memory.base + offset + 7 := Nat.mod_eq_of_lt (by omega)
      _ = memory.base + (offset + 7) := by omega
  have hEffective0 : state.r11 % word64Modulus =
      memory.base + offset := by
    calc
      state.r11 % word64Modulus = (memory.base + offset) % word64Modulus := by rw [hPointer]
      _ = memory.base + offset := Nat.mod_eq_of_lt (by omega)
  have hEffective4 : (state.r11 + 4) % word64Modulus =
      memory.base + (offset + 4) := by
    calc
      (state.r11 + 4) % word64Modulus =
          (memory.base + offset + 4) % word64Modulus := by rw [hPointer]
      _ = memory.base + offset + 4 := Nat.mod_eq_of_lt (by omega)
      _ = memory.base + (offset + 4) := by omega
  have hByte6 : readHeaderByte memory ((state.r11 + 6) % word64Modulus) =
      some (byteAt memory.bytes (offset + 6)) := by
    rw [hEffective6]
    exact readHeaderByte_at_offset memory (offset + 6) (by omega) hAddress6
  have hByte7 : readHeaderByte memory ((state.r11 + 7) % word64Modulus) =
      some (byteAt memory.bytes (offset + 7)) := by
    rw [hEffective7]
    exact readHeaderByte_at_offset memory (offset + 7) (by omega) hAddress7
  have hDword0 : readHeaderDword memory (state.r11 % word64Modulus) =
      some (readLE32 memory.bytes offset) := by
    rw [hEffective0]
    exact readHeaderDword_at_offset memory offset (by omega) (by omega)
  have hDword4 : readHeaderDword memory ((state.r11 + 4) % word64Modulus) =
      some (readLE32 memory.bytes (offset + 4)) := by
    rw [hEffective4]
    exact readHeaderDword_at_offset memory (offset + 4) (by omega) hAddress4
  have hMagicBound :
      ((0xDE00000C : Fin 4294967296).val) < word32Modulus := by
    exact (0xDE00000C : Fin 4294967296).isLt
  have hMagicMod :
      ((0xDE00000C : Fin 4294967296).val) % word32Modulus =
        ((0xDE00000C : Fin 4294967296).val) :=
    Nat.mod_eq_of_lt hMagicBound
  have hTwelveBound : ((12 : Fin 128).val) < word32Modulus := by
    have h := (12 : Fin 128).isLt
    change ((12 : Fin 128).val) < 4294967296
    omega
  have hTwelveMod :
      ((12 : Fin 128).val) % word32Modulus = ((12 : Fin 128).val) :=
    Nat.mod_eq_of_lt hTwelveBound
  have hInodeBound := readLE32_lt memory.bytes offset
  have hInodeMod : readLE32 memory.bytes offset % word32Modulus =
      readLE32 memory.bytes offset := Nat.mod_eq_of_lt hInodeBound
  have hTailBound := readLE32_lt memory.bytes (offset + 4)
  have hTailMod : readLE32 memory.bytes (offset + 4) % word32Modulus =
      readLE32 memory.bytes (offset + 4) := Nat.mod_eq_of_lt hTailBound
  have hLowBound := byteAt_lt_256 memory.bytes (offset + 7)
  have hByte7Mod : byteAt memory.bytes (offset + 7) % word32Modulus =
      byteAt memory.bytes (offset + 7) := Nat.mod_eq_of_lt (by
      change byteAt memory.bytes (offset + 7) < 4294967296
      omega)
  have hLoad : executeValidatorAt memory 0x89 state =
      some (0x8e, { state with rax := byteAt memory.bytes (offset + 6) }) := by
    simpa [executeValidatorAt, fetch_load_name_length] using
      executeHeaderLoadAt_name_length memory state offset hPointer hHeader hEnd
  rcases hFlag with hZero | hOne
  · by_cases hHigh : byteAt memory.bytes (offset + 7) = 0
    · have hLegacy : legacyNameLengthAccepted memory.bytes offset remaining = true := by
        unfold legacyNameLengthAccepted
        simp [hHigh]
      unfold nameLengthDecoderExecution
      rw [hLoad]
      simp [x86Cmp32, hZero, hHigh, hLegacy, hByte7]
    · by_cases hInode : readLE32 memory.bytes offset = 0
      · by_cases hTail : readLE32 memory.bytes (offset + 4) = 0xDE00000C
        · by_cases hTwelve : remaining = 12
          · have hLegacy : legacyNameLengthAccepted memory.bytes offset remaining = true := by
              unfold legacyNameLengthAccepted
              have hChecksum := legacyChecksumTail_of_machine_checks memory.bytes offset
                remaining hInode hTail hTwelve
              simp [hChecksum]
            have hLegacy12 : legacyNameLengthAccepted memory.bytes offset 12 = true := by
              simpa [hTwelve] using hLegacy
            unfold nameLengthDecoderExecution
            rw [hLoad]
            simp [x86Cmp32, hZero, hHigh, hInode, hTail, hTwelve, hByte7,
              hDword0, hDword4, hMagicMod, hTwelveMod, hLegacy12, hRemaining, hByte7Mod]
          · have hTailFalse : legacyChecksumTail memory.bytes offset remaining = false := by
              cases h : legacyChecksumTail memory.bytes offset remaining with
              | false => rfl
              | true =>
                  have hFacts := legacyChecksumTail_machine_facts memory.bytes offset remaining h
                  exact False.elim (hTwelve hFacts.2.2)
            have hLegacy : legacyNameLengthAccepted memory.bytes offset remaining = false := by
              unfold legacyNameLengthAccepted
              simp [hHigh, hTailFalse]
            unfold nameLengthDecoderExecution
            rw [hLoad]
            simp [x86Cmp32, hZero, hHigh, hInode, hTail, hTwelve, hLegacy, hByte7,
              hDword0, hDword4, hMagicMod, hTwelveMod, hRemaining, hByte7Mod,
              Nat.mod_eq_of_lt hRemainingBound]
        · have hTailFalse : legacyChecksumTail memory.bytes offset remaining = false := by
            cases h : legacyChecksumTail memory.bytes offset remaining with
            | false => rfl
            | true =>
                have hFacts := legacyChecksumTail_machine_facts memory.bytes offset remaining h
                exact False.elim (hTail hFacts.2.1)
          have hLegacy : legacyNameLengthAccepted memory.bytes offset remaining = false := by
            unfold legacyNameLengthAccepted
            simp [hHigh, hTailFalse]
          unfold nameLengthDecoderExecution
          rw [hLoad]
          simp [x86Cmp32, hZero, hHigh, hInode, hTail, hLegacy, hByte7, hDword0, hDword4,
            hMagicMod, hByte7Mod, hTailMod]
      · have hTailFalse : legacyChecksumTail memory.bytes offset remaining = false := by
          cases h : legacyChecksumTail memory.bytes offset remaining with
          | false => rfl
          | true =>
              have hFacts := legacyChecksumTail_machine_facts memory.bytes offset remaining h
              exact False.elim (hInode hFacts.1)
        have hLegacy : legacyNameLengthAccepted memory.bytes offset remaining = false := by
          unfold legacyNameLengthAccepted
          simp [hHigh, hTailFalse]
        unfold nameLengthDecoderExecution
        rw [hLoad]
        simp [x86Cmp32, hZero, hHigh, hInode, hLegacy, hByte7, hDword0,
          hByte7Mod, hInodeMod]
  · unfold nameLengthDecoderExecution
    rw [hLoad]
    simp [hOne]

/-- Projecting the pair theorem gives the exact linked decoder control-flow result. -/
theorem nameLengthDecoderExecution_pc_refines
    (memory : HeaderMemory) (state : GuardState) (offset remaining : Nat)
    (hPointer : state.r11 = memory.base + offset)
    (hHeader : offset + 8 ≤ memory.bytes.size)
    (hEnd : memory.base + memory.bytes.size < word64Modulus)
    (hFlag : state.r8 % word32Modulus = 0 ∨
      state.r8 % word32Modulus = 1)
    (hRemaining : state.rbx = remaining)
    (hRemainingBound : remaining < word32Modulus) :
    (nameLengthDecoderExecution memory state).map Prod.fst =
      some (if state.r8 % word32Modulus = 1 ∨
        legacyNameLengthAccepted memory.bytes offset remaining then 0xaf else 0x104) := by
  have hPair := nameLengthDecoderExecution_pair_refines memory state offset remaining
    hPointer hHeader hEnd hFlag hRemaining hRemainingBound
  cases hRun : nameLengthDecoderExecution memory state with
  | none =>
      simp [hRun] at hPair
  | some result =>
      rcases result with ⟨pc, decoded⟩
      by_cases hAccepted : state.r8 % word32Modulus = 1 ∨
          legacyNameLengthAccepted memory.bytes offset remaining
      · have hPairValue : (pc, decoded.rax) =
            (0xaf, byteAt memory.bytes (offset + 6)) := by
          simpa [hRun, hAccepted] using hPair
        have hPc : pc = 0xaf := congrArg Prod.fst hPairValue
        simp [hAccepted, hPc]
      · have hPairValue : (pc, decoded.rax) =
            (0x104, byteAt memory.bytes (offset + 6)) := by
          simpa [hRun, hAccepted] using hPair
        have hPc : pc = 0x104 := congrArg Prod.fst hPairValue
        simp [hAccepted, hPc]

/-- The actual name-length decoder returns the specification's decoded value on acceptance. -/
theorem nameLengthDecoderExecution_value_refines
    (memory : HeaderMemory) (state : GuardState) (offset remaining : Nat)
    (hPointer : state.r11 = memory.base + offset)
    (hHeader : offset + 8 ≤ memory.bytes.size)
    (hEnd : memory.base + memory.bytes.size < word64Modulus)
    (hFlag : state.r8 % word32Modulus = 0 ∨
      state.r8 % word32Modulus = 1)
    (hRemaining : state.rbx = remaining)
    (hRemainingBound : remaining < word32Modulus)
    (hAccepted : state.r8 % word32Modulus = 1 ∨
      legacyNameLengthAccepted memory.bytes offset remaining) :
    (nameLengthDecoderExecution memory state).map
      (fun result => (result.1, result.2.rax)) =
        some (0xaf, recordNameLength memory.bytes offset
          (state.r8 % word32Modulus = 1) remaining) := by
  have hPair := nameLengthDecoderExecution_pair_refines memory state offset remaining
    hPointer hHeader hEnd hFlag hRemaining hRemainingBound
  have hNameValue :
      recordNameLength memory.bytes offset
        (state.r8 % word32Modulus = 1) remaining =
          byteAt memory.bytes (offset + 6) := by
    rcases hFlag with hZero | hOne
    · have hLegacy : legacyNameLengthAccepted memory.bytes offset remaining = true := by
        simpa [hZero] using hAccepted
      simpa [hZero] using
        legacyNameLengthAccepted_value memory.bytes offset remaining hLegacy
    · simp [recordNameLength, hOne]
  simpa [hAccepted, hNameValue] using hPair

/--
The linked record-length instructions accept exactly the four geometry
conditions in the directory-record specification. R12D retains rec_len on
both the success and failure exits.
-/
theorem recordLengthGeometryExecution_refines
    (memory : HeaderMemory) (state : GuardState) (nameLen remaining recLen : Nat)
    (hR12 : state.r12 = recLen)
    (hName : state.rax = nameLen)
    (hRemaining : state.rbx = remaining)
    (hNameBound : nameLen ≤ 255)
    (hRemainingBound : remaining < word32Modulus)
    (hRecBound : recLen < 65536) :
    (recordLengthGeometryExecution memory state).map
      (fun result => (result.1, result.2.r12)) =
      some (if 8 ≤ recLen ∧ recLen % 4 = 0 ∧
          recLen ≤ remaining ∧ nameLen + 8 ≤ recLen
        then (0xd0, recLen) else (0x104, recLen)) := by
  have hRec32 : recLen < word32Modulus := by
    change recLen < 4294967296
    omega
  have hNameEndBound : nameLen + 8 < word32Modulus := by
    change nameLen + 8 < 4294967296
    omega
  have hEightBound : 8 < word32Modulus := by decide
  have hThree : ((3 : Fin 4294967296).val) = 3 := by decide
  have hEight : ((8 : Fin 128).val) = 8 := by decide
  have hAlignmentMask : and32 recLen 3 = recLen % 4 := by
    rw [and32_of_mask_lt recLen 3 (by decide)]
    simpa using (Nat.and_two_pow_sub_one_eq_mod recLen 2)
  have hCmpMinimum :
      (x86Cmp32 recLen ((8 : Fin 128).val)).carry = decide (recLen < 8) := by
    simpa [hEight, x86Jb] using x86Jb_cmp32_eq recLen 8 hRec32 hEightBound
  have hCmpRemaining :
      x86Ja (x86Cmp32 recLen remaining) = decide (remaining < recLen) :=
    x86Ja_cmp32_eq recLen remaining hRec32 hRemainingBound
  have hCmpNameEnd :
      x86Ja (x86Cmp32 (nameLen + 8) recLen) =
        decide (recLen < nameLen + 8) :=
    x86Ja_cmp32_eq (nameLen + 8) recLen hNameEndBound hRec32
  by_cases hMinimum : 8 ≤ recLen
  · have hNotShort : ¬ recLen < 8 := by omega
    by_cases hAligned : recLen % 4 = 0
    · by_cases hWithin : recLen ≤ remaining
      · have hNotBeyond : ¬ remaining < recLen := by omega
        by_cases hNameFits : nameLen + 8 ≤ recLen
        · have hNotNameTooLong : ¬ recLen < nameLen + 8 := by omega
          simp [recordLengthGeometryExecution, hR12, hName, hRemaining,
            hMinimum, hNotShort, hAligned, hThree, hWithin, hNotBeyond, hNameFits,
            hNotNameTooLong, hAlignmentMask, hCmpMinimum, hCmpRemaining,
            hCmpNameEnd, Nat.mod_eq_of_lt hNameEndBound]
        · have hNameTooLong : recLen < nameLen + 8 := by omega
          simp [recordLengthGeometryExecution, hR12, hName, hRemaining,
            hMinimum, hNotShort, hAligned, hThree, hWithin, hNotBeyond, hNameFits,
            hNameTooLong, hAlignmentMask, hCmpMinimum, hCmpRemaining,
            hCmpNameEnd, Nat.mod_eq_of_lt hNameEndBound]
      · have hSpanTooLong : remaining < recLen := by omega
        simp [recordLengthGeometryExecution, hR12, hRemaining,
          hMinimum, hNotShort, hAligned, hThree, hWithin, hSpanTooLong,
          hAlignmentMask, hCmpMinimum, hCmpRemaining]
    · have hMisaligned : recLen % 4 ≠ 0 := by omega
      simp [recordLengthGeometryExecution, hR12, hMinimum, hNotShort,
        hAligned, hThree, hAlignmentMask, hCmpMinimum]
  · have hTooShort : recLen < 8 := by omega
    simp [recordLengthGeometryExecution, hR12, hMinimum, hTooShort, hCmpMinimum]

theorem recordLengthExecution_refines
    (memory : HeaderMemory) (state : GuardState) (offset nameLen remaining : Nat)
    (hPointer : state.r11 = memory.base + offset)
    (hHeader : offset + 8 ≤ memory.bytes.size)
    (hEnd : memory.base + memory.bytes.size < word64Modulus)
    (hName : state.rax = nameLen)
    (hRemaining : state.rbx = remaining)
    (hNameBound : nameLen ≤ 255)
    (hRemainingBound : remaining < word32Modulus) :
    (recordLengthExecution memory state).map
      (fun result => (result.1, result.2.r12)) =
      some (if 8 ≤ readLE16 memory.bytes (offset + 4) ∧
          readLE16 memory.bytes (offset + 4) % 4 = 0 ∧
          readLE16 memory.bytes (offset + 4) ≤ remaining ∧
          nameLen + 8 ≤ readLE16 memory.bytes (offset + 4)
        then (0xd0, readLE16 memory.bytes (offset + 4))
        else (0x104, readLE16 memory.bytes (offset + 4))) := by
  let recLen := readLE16 memory.bytes (offset + 4)
  have hLoadOld := executeHeaderLoadAt_record_length memory state offset
    hPointer hHeader hEnd
  have hLoad : executeValidatorAt memory 0xaf state =
      some (0xb4, { state with r12 := recLen }) := by
    simpa [executeValidatorAt, fetch_load_record_length] using hLoadOld
  have hRun : recordLengthExecution memory state =
      recordLengthGeometryExecution memory { state with r12 := recLen } := by
    simp [recordLengthExecution, hLoad]
  have hGeometry := recordLengthGeometryExecution_refines memory
    { state with r12 := recLen } nameLen remaining recLen rfl hName hRemaining
    hNameBound hRemainingBound (readLE16_lt memory.bytes (offset + 4))
  rw [hRun]
  simpa [recLen] using hGeometry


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
