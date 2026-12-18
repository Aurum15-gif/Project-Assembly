import ProjectAssembly.Ext4ValidatorTrace

namespace ProjectAssembly.Ext4.Validator

open ProjectAssembly.Ext4

/-! The active-entry path starts at .name (0xd0). The checked loads below
use the pointer constructed at 0x85 and the bytes from the same snapshot
as the decoder. The only exits are .next (0xfc) and .bad (0x104). -/

private theorem inodeRead (m : HeaderMemory) (s : GuardState) (o : Nat)
    (ptr : s.r11 = m.base + o) (header : o + 8 ≤ m.bytes.size)
    (endAddr : m.base + m.bytes.size < word64Modulus) :
    readHeaderDword m (s.r11 % word64Modulus) = some (readLE32 m.bytes o) := by
  rw [Nat.mod_eq_of_lt (by omega : s.r11 < word64Modulus), ptr]
  exact readHeaderDword_at_offset m o (by omega) (by omega)

private theorem typeRead (m : HeaderMemory) (s : GuardState) (o : Nat)
    (ptr : s.r11 = m.base + o) (header : o + 8 ≤ m.bytes.size)
    (endAddr : m.base + m.bytes.size < word64Modulus) :
    readHeaderByte m ((s.r11 + 7) % word64Modulus) =
      some (byteAt m.bytes (o + 7)) := by
  rw [Nat.mod_eq_of_lt (by omega : s.r11 + 7 < word64Modulus), ptr, Nat.add_assoc]
  exact readHeaderByte_at_offset m _ (by omega) (by omega)

/-- The SIB address uses the decremented zero-extended EAX. No wrapped or
out-of-range address can supply either comparison, even for bad names. -/
theorem nameRead (m : HeaderMemory) (s : GuardState) (start i : Nat)
    (ptr : s.r11 + 8 = m.base + start) (index : s.rax = i)
    (bound : start + i < m.bytes.size)
    (endAddr : m.base + m.bytes.size < word64Modulus) :
    s.r11 + s.rax + 8 < word64Modulus ∧
    readHeaderByte m ((s.r11 + s.rax + 8) % word64Modulus) =
      some (byteAt m.bytes (start + i)) := by
  have safe : s.r11 + s.rax + 8 < word64Modulus := by omega
  refine ⟨safe, ?_⟩
  rw [Nat.mod_eq_of_lt safe, show s.r11 + s.rax + 8 = m.base + (start + i) by omega]
  exact readHeaderByte_at_offset m _ bound (by omega)

private def compareState (s : GuardState) (f : X86UnsignedCmp) :=
  { s with carry := f.carry, zero := f.zero }

/-- A two-instruction comparison followed by a conditional jump. -/
private theorem cmpZero (m : HeaderMemory) (s : GuardState) (v : Nat)
    (read : readHeaderDword m (s.r11 % word64Modulus) = some v) :
    Steps m 0xd0 s (if (x86Cmp32 v 0).zero then 0xfc else 0xd6)
      (compareState s (x86Cmp32 v 0)) := by
  have cmp : executeValidatorAt m 0xd0 s = some (0xd4, compareState s (x86Cmp32 v 0)) := by
    have f : fetch 0xd0 = some ⟨0xd0, .cmpInodeZero⟩ := by decide +kernel
    simp [executeValidatorAt, f, read, compareState, Line.after, Line.bytes, Op.encode]
  refine .cons cmp (.single ?_)
  have f : fetch 0xd4 = some ⟨0xd4, .jcc .equal .short 0xfc⟩ := by decide +kernel
  simp [executeValidatorAt, f, compareState, guardBranchTaken, Line.after, Line.bytes,
    Op.encode, displacement, Distance.modulus]

private theorem cmpLimit (m : HeaderMemory) (s : GuardState) (v : Nat)
    (read : readHeaderDword m (s.r11 % word64Modulus) = some v) :
    Steps m 0xd6 s (if x86Ja (x86Cmp32 v s.rcx) then 0x104 else 0xdb)
      (compareState s (x86Cmp32 v s.rcx)) := by
  have cmp : executeValidatorAt m 0xd6 s = some (0xd9, compareState s (x86Cmp32 v s.rcx)) := by
    have f : fetch 0xd6 = some ⟨0xd6, .cmpInodeEcx⟩ := by decide +kernel
    simp [executeValidatorAt, f, read, compareState, Line.after, Line.bytes, Op.encode]
  refine .cons cmp (.single ?_)
  have f : fetch 0xd9 = some ⟨0xd9, .jcc .above .short 0x104⟩ := by decide +kernel
  simp [executeValidatorAt, f, compareState, guardBranchTaken, Line.after, Line.bytes,
    Op.encode, displacement, Distance.modulus]

private theorem cmpType (m : HeaderMemory) (s : GuardState) (v : Nat)
    (read : readHeaderByte m ((s.r11 + 7) % word64Modulus) = some v)
    (bound : v < 256) :
    Steps m 0xdb s (if x86Ja (x86Cmp8 v 7) then 0x104 else 0xe2)
      (compareState s (x86Cmp8 v 7)) := by
  have v32 : v < word32Modulus := by unfold word32Modulus; omega
  have eq : x86Cmp32 v 7 = x86Cmp8 v 7 := by
    simp [x86Cmp32, x86Cmp8, Nat.mod_eq_of_lt v32, Nat.mod_eq_of_lt bound,
      show 7 % word32Modulus = 7 by decide]
  have cmp : executeValidatorAt m 0xdb s = some (0xe0, compareState s (x86Cmp8 v 7)) := by
    have f : fetch 0xdb = some ⟨0xdb, .cmpType 7⟩ := by decide +kernel
    simp [executeValidatorAt, f, read, compareState, Line.after, Line.bytes, Op.encode,
      show (7 : Fin 256).val = 7 by decide, eq]
  refine .cons cmp (.single ?_)
  have f : fetch 0xe0 = some ⟨0xe0, .jcc .above .short 0x104⟩ := by decide +kernel
  simp [executeValidatorAt, f, compareState, guardBranchTaken, Line.after, Line.bytes,
    Op.encode, displacement, Distance.modulus]

/-- Both unsigned JA branches. This statement also handles an arbitrary
zero inode when starting directly at the metadata macro. -/
theorem activeMetadataSteps (m : HeaderMemory) (s : GuardState) (o : Nat)
    (ptr : s.r11 = m.base + o) (header : o + 8 ≤ m.bytes.size)
    (endAddr : m.base + m.bytes.size < word64Modulus) :
    ∃ c z, Steps m 0xd6 s
      (if ext4ActiveMetadataMacroAccepts (readLE32 m.bytes o) s.rcx
          (byteAt m.bytes (o + 7)) then 0xe2 else 0x104)
      { s with carry := c, zero := z } := by
  have first := cmpLimit m s _ (inodeRead m s o ptr header endAddr)
  cases upper : x86Ja (x86Cmp32 (readLE32 m.bytes o) s.rcx) with
  | true =>
      simp only [upper, ↓reduceIte] at first
      simp only [ext4ActiveMetadataMacroAccepts, upper, Bool.not_true, Bool.false_and,
        Bool.false_eq_true, ↓reduceIte]
      exact ⟨_, _, first⟩
  | false =>
      let mid := compareState s (x86Cmp32 (readLE32 m.bytes o) s.rcx)
      simp only [upper, Bool.false_eq_true, ↓reduceIte] at first
      have last := cmpType m mid _ (typeRead m mid o ptr header endAddr)
        (byteAt_lt_256 m.bytes (o + 7))
      have run := first.trans last
      let flags := x86Cmp8 (byteAt m.bytes (o + 7)) 7
      refine ⟨flags.carry, flags.zero, ?_⟩
      cases hi : x86Ja (x86Cmp8 (byteAt m.bytes (o + 7)) 7) <;>
        simp [ext4ActiveMetadataMacroAccepts, upper, hi] at run ⊢ <;> exact run

private theorem testLength (m : HeaderMemory) (s : GuardState) (n : Nat)
    (a : s.rax = n) (bound : n < word32Modulus) :
    Steps m 0xe2 s (if n = 0 then 0x104 else 0xe6)
      { s with carry := false, zero := decide (n = 0) } := by
  have test : executeValidatorAt m 0xe2 s =
      some (0xe4, { s with carry := false, zero := decide (n = 0) }) := by
    have f : fetch 0xe2 = some ⟨0xe2, .testEax⟩ := by decide +kernel
    simp [executeValidatorAt, f, executeValidatorScalar, a, Nat.mod_eq_of_lt bound,
      Line.after, Line.bytes, Op.encode]
  refine .cons test (.single ?_)
  have f : fetch 0xe4 = some ⟨0xe4, .jcc .equal .short 0x104⟩ := by decide +kernel
  simp [executeValidatorAt, f, guardBranchTaken, Line.after, Line.bytes,
    Op.encode, displacement, Distance.modulus]

private theorem decIndex (m : HeaderMemory) (s : GuardState) (i : Nat)
    (a : s.rax = i+1) (bound : i + 1 < word32Modulus) :
    executeValidatorAt m 0xe6 s =
      some (0xe8, { s with rax := i, zero := decide (i = 0) }) := by
  have f : fetch 0xe6 = some ⟨0xe6, .decEax⟩ := by decide +kernel
  simp [executeValidatorAt, f, executeValidatorScalar, a,
    sub32_of_no_borrow bound (by omega : 1 ≤ i + 1), Line.after, Line.bytes, Op.encode]

private theorem cmpNul (m : HeaderMemory) (s : GuardState) (v : Nat)
    (read : readHeaderByte m ((s.r11 + s.rax + 8) % word64Modulus) = some v)
    (bound : v < 256) :
    Steps m 0xe8 s (if v = 0 then 0x104 else 0xf0)
      (compareState s (x86Cmp8 v 0)) := by
  have cmp : executeValidatorAt m 0xe8 s = some (0xee, compareState s (x86Cmp8 v 0)) := by
    have f : fetch 0xe8 = some ⟨0xe8, .cmpName 0⟩ := by decide +kernel
    simp [executeValidatorAt, f, read, compareState, Line.after, Line.bytes, Op.encode]
  refine .cons cmp (.single ?_)
  have f : fetch 0xee = some ⟨0xee, .jcc .equal .short 0x104⟩ := by decide +kernel
  simp [executeValidatorAt, f, guardBranchTaken, compareState, x86Cmp8,
    Nat.mod_eq_of_lt bound, Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

private theorem cmpSlash (m : HeaderMemory) (s : GuardState) (v : Nat)
    (read : readHeaderByte m ((s.r11 + s.rax + 8) % word64Modulus) = some v)
    (bound : v < 256) :
    Steps m 0xf0 s (if v = 47 then 0x104 else 0xf8)
      (compareState s (x86Cmp8 v 47)) := by
  have cmp : executeValidatorAt m 0xf0 s = some (0xf6, compareState s (x86Cmp8 v 47)) := by
    have f : fetch 0xf0 = some ⟨0xf0, .cmpName 47⟩ := by decide +kernel
    simp [executeValidatorAt, f, read, compareState, Line.after, Line.bytes, Op.encode,
      show (47 : Fin 256).val = 47 by decide]
  refine .cons cmp (.single ?_)
  have f : fetch 0xf6 = some ⟨0xf6, .jcc .equal .short 0x104⟩ := by decide +kernel
  simp [executeValidatorAt, f, guardBranchTaken, compareState, x86Cmp8,
    Nat.mod_eq_of_lt bound, Line.after, Line.bytes, Op.encode, displacement, Distance.modulus]

private theorem testIndex (m : HeaderMemory) (s : GuardState) (i : Nat)
    (a : s.rax = i) (bound : i < word32Modulus) :
    Steps m 0xf8 s (if i = 0 then 0xfc else 0xe6)
      { s with carry := false, zero := decide (i = 0) } := by
  have test : executeValidatorAt m 0xf8 s =
      some (0xfa, { s with carry := false, zero := decide (i = 0) }) := by
    have f : fetch 0xf8 = some ⟨0xf8, .testEax⟩ := by decide +kernel
    simp [executeValidatorAt, f, executeValidatorScalar, a, Nat.mod_eq_of_lt bound,
      Line.after, Line.bytes, Op.encode]
  refine .cons test (.single ?_)
  have f : fetch 0xfa = some ⟨0xfa, .jcc .notEqual .short 0xe6⟩ := by decide +kernel
  by_cases h : i = 0 <;>
    simp [executeValidatorAt, f, guardBranchTaken, Line.after, Line.bytes,
      Op.encode, displacement, Distance.modulus, h]

/-- Postcondition for a name scan. Status, frame, R12D, R10, R11 and the
input registers are identical on both exits. -/
def ScanExit (m : HeaderMemory) (pc : Nat) (s : GuardState) (accepted : Bool) : Prop :=
  ∃ ax c z, Steps m pc s (if accepted then 0xfc else 0x104)
    { s with rax := ax, carry := c, zero := z }

private theorem backwards (m : HeaderMemory) (start n : Nat)
    (s : GuardState) (ptr : s.r11 + 8 = m.base + start) (a : s.rax = n)
    (bound : n < word32Modulus) (body : start + n ≤ m.bytes.size)
    (endAddr : m.base + m.bytes.size < word64Modulus) :
    ScanExit m (if n = 0 then 0xfc else 0xe6) s
      (ext4NameBytesValidReverse m.bytes start n) := by
  induction n generalizing s with
  | zero =>
      simp only [ext4NameBytesValidReverse, ↓reduceIte]
      exact ⟨s.rax, s.carry, s.zero, .refl⟩
  | succ i ih =>
      let indexed := { s with rax := i, zero := decide (i = 0) }
      let value := byteAt m.bytes (start + i)
      have width : value < 256 := byteAt_lt_256 _ _
      have load := (nameRead m indexed start i ptr rfl (by omega) endAddr).2
      have first := Trace.cons (decIndex m s i a bound) (cmpNul m indexed value load width)
      simp only [Nat.succ_ne_zero, ↓reduceIte, ext4NameBytesValidReverse]
      by_cases nul : value = 0
      · rw [ite_eq_left nul] at first
        simp [← show value = byteAt m.bytes (start + i) from rfl, nul]
        exact ⟨_, _, _, first⟩
      rw [ite_eq_right nul] at first
      let afterNul := compareState indexed (x86Cmp8 value 0)
      have second := first.trans (cmpSlash m afterNul value load width)
      by_cases slash : value = 47
      · rw [ite_eq_left slash] at second
        simp [← show value = byteAt m.bytes (start + i) from rfl, slash]
        exact ⟨_, _, _, second⟩
      rw [ite_eq_right slash] at second
      let afterSlash := compareState afterNul (x86Cmp8 value 47)
      have visit := second.trans (testIndex m afterSlash i rfl (by omega))
      let loop := { afterSlash with carry := false, zero := decide (i = 0) }
      obtain ⟨ax, c, z, rest⟩ := ih loop ptr rfl (by omega) (by omega)
      simp [← show value = byteAt m.bytes (start + i) from rfl,
        show (value != 0) = true from bne_iff_ne.mpr nul,
        show (value != 47) = true from bne_iff_ne.mpr slash]
      exact ⟨ax, c, z, visit.trans rest⟩

/-- TEST/JE handles zero first. For a positive name the loop uses DEC and
the two checked byte comparisons, revisiting 0xe6 only on a smaller index. -/
theorem nameBytesSteps (m : HeaderMemory) (s : GuardState) (start n : Nat)
    (ptr : s.r11 + 8 = m.base + start) (a : s.rax = n)
    (bound : n < word32Modulus) (body : start + n ≤ m.bytes.size)
    (endAddr : m.base + m.bytes.size < word64Modulus) :
    ScanExit m 0xe2 s (ext4ValidateNameBytesInstructions m.bytes start n n) := by
  have first := testLength m s n a bound
  unfold ext4ValidateNameBytesInstructions
  by_cases empty : n = 0
  · rw [ite_eq_left empty] at first
    simp [empty]
    exact ⟨_, _, _, first⟩
  rw [ite_eq_right empty] at first
  obtain ⟨ax, c, z, rest⟩ := backwards m start n
    { s with carry := false, zero := decide (n = 0) } ptr a bound body endAddr
  rw [ite_eq_right empty] at rest
  simp [empty, ext4NameByteScanFuel_refines _ _ _ _ (Nat.le_refl n)]
  exact ⟨ax, c, z, first.trans rest⟩

/-- The zero-inode branch bypasses metadata and name validation. The active
case reads the limit from ECX and the type directly from byte 7. -/
theorem activeEntrySteps (m : HeaderMemory) (s : GuardState) (o n : Nat)
    (ptr : s.r11 = m.base + o) (a : s.rax = n) (bound : n < word32Modulus)
    (body : o + 8 + n ≤ m.bytes.size)
    (endAddr : m.base + m.bytes.size < word64Modulus) :
    ScanExit m 0xd0 s (ext4ActiveInstructions m.bytes o s.rcx n) := by
  have header : o + 8 ≤ m.bytes.size := by omega
  have first := cmpZero m s _ (inodeRead m s o ptr header endAddr)
  unfold ext4ActiveInstructions
  dsimp only
  split
  next deleted =>
    rw [ite_eq_left deleted] at first
    exact ⟨_, _, _, first⟩
  next active =>
    rw [ite_eq_right active] at first
    let mid := compareState s (x86Cmp32 (readLE32 m.bytes o) 0)
    obtain ⟨c, z, metadata⟩ := activeMetadataSteps m mid o ptr header endAddr
    have checked := first.trans metadata
    change Steps m 0xd0 s
      (if ext4ActiveMetadataMacroAccepts (readLE32 m.bytes o) s.rcx
          (byteAt m.bytes (o + 7)) then 0xe2 else 0x104)
      { s with carry := c, zero := z } at checked
    cases accepted : ext4ActiveMetadataMacroAccepts (readLE32 m.bytes o)
        s.rcx (byteAt m.bytes (o + 7)) with
    | false =>
        simp [accepted] at checked
        simp only [Bool.false_and]
        exact ⟨_, _, _, checked⟩
    | true =>
        simp [accepted] at checked
        simp only [Bool.true_and]
        obtain ⟨ax, cf, zf, rest⟩ := nameBytesSteps m
          { s with carry := c, zero := z } (o + 8) n
          (by change s.r11 + 8 = _; omega) a bound body endAddr
        exact ⟨ax, cf, zf, checked.trans rest⟩

/-- Derive the name footprint from the geometry accepted by the linked
decoder. The bound holds even when the subsequent metadata checks fail. -/
theorem acceptedBodyBounds (m : HeaderMemory) (block o n : Nat)
    (narrow : n ≤ 255) (size : m.bytes.size ≤ 4194304)
    (endAddr : m.base + m.bytes.size < word64Modulus)
    (geometry : ext4RecordLengthMacroAccepts (readLE16 m.bytes (o + 4)) n
      (remainingInBlock m.bytes.size block o) = true) :
    o + 8 + n ≤ m.bytes.size ∧
    ∀ i, i < n → o % block + 8 + i < block ∧
      m.base + o + 8 + i < word64Modulus ∧
      readHeaderByte m (m.base + o + 8 + i) = some (byteAt m.bytes (o + 8 + i)) := by
  rw [ext4RecordLengthMacroAccepts_refines _ _ _ (readLE16_lt _ _) narrow
    (remainingInBlock_lt _ _ _ size)] at geometry
  unfold remainingInBlock at geometry
  refine ⟨by omega, ?_⟩
  intro i hi
  refine ⟨by omega, by omega, ?_⟩
  rw [show m.base + o + 8 + i = m.base + (o + 8 + i) by omega]
  exact readHeaderByte_at_offset m _ (by omega) (by omega)

/-- Starting after a successful geometry check, the linked code runs to
.next precisely for the active-entry clause of directoryRecordValid. -/
theorem linkedActiveEntry_refines {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (m : HeaderMemory) (s : GuardState)
    (o block : Nat) (typed : Bool)
    (ptr : s.r11 = m.base + o)
    (a : s.rax = recordNameLength m.bytes o typed (remainingInBlock m.bytes.size block o))
    (narrow : s.rax ≤ 255) (count : s.rcx < word32Modulus)
    (size : m.bytes.size ≤ 4194304) (endAddr : m.base + m.bytes.size < word64Modulus)
    (geometry : ext4RecordLengthMacroAccepts (readLE16 m.bytes (o + 4)) s.rax
      (remainingInBlock m.bytes.size block o) = true) :
    ∃ ax cf zf, Trace (linkedStep kernel base m) 0xd0 s
      (if readLE32 m.bytes o = 0 ∨
          (readLE32 m.bytes o ≤ s.rcx ∧ recordFileType m.bytes o typed ≤ 7 ∧
           0 < s.rax ∧ nameBytesValid m.bytes (o + 8) s.rax = true)
        then 0xfc else 0x104)
      { s with rax := ax, carry := cf, zero := zf } := by
  have body := (acceptedBodyBounds m block o s.rax narrow size endAddr geometry).1
  obtain ⟨ax, cf, zf, run⟩ := activeEntrySteps m s o s.rax ptr rfl
    (by unfold word32Modulus; omega) body endAddr
  refine ⟨ax, cf, zf, ?_⟩
  have spec := ext4ActiveInstructions_refines m.bytes o (remainingInBlock m.bytes.size block o)
    s.rcx typed count (a ▸ narrow)
  rw [← a] at spec
  have exec := run.linked linked
  by_cases deleted : readLE32 m.bytes o = 0 <;>
    simpa only [spec, deleted, ↓reduceIte, true_or, false_or] using exec

/-- Standalone metadata fragment, with no assumption that an earlier
zero-inode branch was taken or skipped. -/
theorem linkedMetadata_refines {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (m : HeaderMemory) (s : GuardState) (o : Nat)
    (ptr : s.r11 = m.base + o) (header : o + 8 ≤ m.bytes.size)
    (endAddr : m.base + m.bytes.size < word64Modulus) (count : s.rcx < word32Modulus) :
    ∃ cf zf, Trace (linkedStep kernel base m) 0xd6 s
      (if readLE32 m.bytes o ≤ s.rcx ∧ byteAt m.bytes (o + 7) ≤ 7 then 0xe2 else 0x104)
      { s with carry := cf, zero := zf } := by
  obtain ⟨cf, zf, run⟩ := activeMetadataSteps m s o ptr header endAddr
  refine ⟨cf, zf, ?_⟩
  simpa only [ext4ActiveMetadataMacroAccepts_refines _ _ _ (readLE32_lt _ _) count
    (byteAt_lt_256 _ _)] using run.linked linked

/-- The standalone name path needs just the name bytes. In particular a zero
length rejects without a memory operand, even on an empty snapshot. -/
theorem linkedNameBytes_refines {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (m : HeaderMemory) (s : GuardState) (start : Nat)
    (ptr : s.r11 + 8 = m.base + start) (bound : s.rax < word32Modulus)
    (body : start + s.rax ≤ m.bytes.size)
    (endAddr : m.base + m.bytes.size < word64Modulus) :
    ∃ ax cf zf, Trace (linkedStep kernel base m) 0xe2 s
      (if 0 < s.rax ∧ nameBytesValid m.bytes start s.rax = true then 0xfc else 0x104)
      { s with rax := ax, carry := cf, zero := zf } := by
  obtain ⟨ax, cf, zf, run⟩ := nameBytesSteps m s start s.rax ptr rfl bound body endAddr
  refine ⟨ax, cf, zf, ?_⟩
  simpa only [ext4ValidateNameBytesInstructions_refines _ _ _ _ (Nat.le_refl _),
    Bool.and_eq_true, decide_eq_true_eq] using run.linked linked

end ProjectAssembly.Ext4.Validator
