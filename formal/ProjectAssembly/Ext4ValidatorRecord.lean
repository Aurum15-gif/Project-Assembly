import ProjectAssembly.Ext4ValidatorActive
import ProjectAssembly.Ext4ValidatorSlices

namespace ProjectAssembly.Ext4.Validator

open ProjectAssembly.Ext4

def GuardState.block (s : GuardState) := s.rdx % word32Modulus
def GuardState.count (s : GuardState) := s.rcx % word32Modulus
def GuardState.flag (s : GuardState) := s.r8 % word32Modulus
def GuardState.typed (s : GuardState) := decide (s.flag = 1)

/-- Preconditions at .record, excluding the changing offset and status.
Only the low halves of RDX, RCX and R8 have argument significance. -/
structure ScanInput (m : HeaderMemory) (s : GuardState) : Prop where
  base : s.rdi = m.base
  size : s.rsi = m.bytes.size
  small : s.rsi ≤ 4194304
  endAddr : m.base + m.bytes.size < word64Modulus
  block : s.block = 1024 ∨ s.block = 2048 ∨ s.block = 4096
  flag : s.flag = 0 ∨ s.flag = 1

theorem GuardState.count_lt (s : GuardState) : s.count < word32Modulus :=
  Nat.mod_lt _ (by decide)

def GuardState.span (s : GuardState) := remainingInBlock s.rsi s.block s.r10

/-- This packages just the scratch registers. The cursor, status, stack,
and all six argument registers are unchanged. -/
def GuardState.scratch (s : GuardState) (ax bx ptr len : Nat) (cf zf : Bool) : GuardState :=
  { s with rax := ax, rbx := bx, r11 := ptr, r12 := len, carry := cf, zero := zf }

theorem spanSteps (m : HeaderMemory) (s : GuardState) (input : ScanInput m s)
    (offset : s.r10 ≤ s.rsi) :
    ∃ cf zf, Steps m 0x6b s (if s.span < 8 then 0x104 else 0x89)
      (s.scratch (s.rsi - s.r10) s.span
        (if s.span < 8 then s.r11 else m.base + s.r10) s.r12 cf zf) := by
  let flags := x86Cmp32 (s.block - s.r10 % s.block) (s.rsi - s.r10)
  let mid := s.scratch (s.rsi - s.r10) s.span s.r11 s.r12 flags.carry flags.zero
  have first : Steps m 0x6b s 0x80 mid :=
    remainingSteps m 8 0x6b s
      (remainingInBlockMacroExecution_low32 s s.block rfl offset input.small input.block)
  have bound : mid.rbx < word32Modulus := remainingInBlock_lt _ _ _ input.small
  have second := headerSteps m mid (headerGuardExecution_refines mid bound)
  have addr : (mid.rdi + mid.r10) % word64Modulus = m.base + s.r10 := by
    change (s.rdi + s.r10) % word64Modulus = _
    rw [input.base]
    have := input.endAddr
    have := input.size
    exact Nat.mod_eq_of_lt (by omega)
  rw [addr] at second
  exact ⟨_, _, first.trans second⟩

/-- A real trace to .bad or .next. Only the latter requires R12D to
contain a particular value. Failure must still preserve all live inputs. -/
def RecordPath (m : HeaderMemory) (s : GuardState) (result : Option Nat) : Prop :=
  ∃ ax bx ptr len cf zf, Steps m 0x6b s (if result.isSome then 0xfc else 0x104)
    (s.scratch ax bx ptr len cf zf) ∧ ∀ n, result = some n → len = n

private theorem RecordPath.reject {m : HeaderMemory} {s : GuardState}
    {ax bx ptr len : Nat} {cf zf : Bool}
    (run : Steps m 0x6b s 0x104 (s.scratch ax bx ptr len cf zf)) :
    RecordPath m s none :=
  ⟨ax, bx, ptr, len, cf, zf, run, by intro n h; cases h⟩

private theorem RecordPath.accept {m : HeaderMemory} {s : GuardState}
    {ax bx ptr len : Nat} {cf zf : Bool}
    (run : Steps m 0x6b s 0xfc (s.scratch ax bx ptr len cf zf)) :
    RecordPath m s (some len) :=
  ⟨ax, bx, ptr, len, cf, zf, run, fun _ h => Option.some.inj h⟩

/-- Once the span is known the M508 model makes exactly three decisions.
In particular the legacy length limit is checked before the geometry. -/
private theorem recordModel (m : HeaderMemory) (s : GuardState)
    (input : ScanInput m s) (offset : s.r10 ≤ s.rsi) :
    let length := recordNameLength m.bytes s.r10 s.typed s.span
    let recLen := readLE16 m.bytes (s.r10 + 4)
    ext4DirentInstructions m.bytes s.rsi s.block s.count s.typed s.r10 =
      if s.span < 8 then none
      else if length ≤ 255 ∧ ext4RecordLengthMacroAccepts recLen length s.span then
        if ext4ActiveInstructions m.bytes s.r10 s.rcx length then some recLen else none
      else none := by
  intro length recLen
  have hr : s.span < word32Modulus := remainingInBlock_lt _ _ _ input.small
  have low : ext4ActiveInstructions m.bytes s.r10 s.count length =
      ext4ActiveInstructions m.bytes s.r10 s.rcx length := by
    simp [ext4ActiveInstructions, ext4ActiveMetadataMacroAccepts, x86Cmp32, GuardState.count]
  have span : ext4RemainingInBlockInstructions s.rsi s.block s.r10 = s.span :=
    ext4RemainingInBlockInstructions_refines _ _ _ input.block input.small offset
  simp only [ext4DirentInstructions, span, x86Jb_cmp32_eq _ 8 hr (by decide),
    ext4DecodeNameLengthInstructions_refines, decide_eq_true_eq]
  unfold length at low ⊢
  by_cases h : recordNameLength m.bytes s.r10 s.typed s.span ≤ 255
  · simp only [h, ↓reduceIte, true_and, low, recLen]
  · simp only [h, ↓reduceIte, false_and]

/-- All record instructions, from the span calculation up to the .bad or
.next label. No well-formed input or prior active-entry check is assumed. -/
theorem recordSteps (m : HeaderMemory) (s : GuardState)
    (input : ScanInput m s) (offset : s.r10 ≤ s.rsi) :
    RecordPath m s (ext4DirentInstructions m.bytes s.rsi s.block s.count s.typed s.r10) := by
  rw [recordModel m s input offset]
  obtain ⟨cf, zf, head⟩ := spanSteps m s input offset
  by_cases short : s.span < 8
  · rw [ite_eq_left short] at head ⊢
    exact .reject head
  simp only [ite_eq_right short] at head ⊢
  let start := s.scratch (s.rsi - s.r10) s.span (m.base + s.r10) s.r12 cf zf
  have hs : s.span < word32Modulus := remainingInBlock_lt _ _ _ input.small
  have header : s.r10 + 8 ≤ m.bytes.size := by
    have := input.size
    unfold GuardState.span remainingInBlock at short
    omega
  let n := recordNameLength m.bytes s.r10 s.typed s.span
  let len := readLE16 m.bytes (s.r10 + 4)
  obtain ⟨bx, cf', zf', decoded, value⟩ := decodeGeometryExecution_refines m start
    s.r10 s.span rfl header input.endAddr input.flag rfl hs
  have run := head.trans (decodeSteps m start decoded)
  let after := s.scratch (byteAt m.bytes (s.r10 + 6)) bx (m.base + s.r10)
    (if n ≤ 255 then len else s.r12) cf' zf'
  change Steps m 0x6b s (if n ≤ 255 ∧ ext4RecordLengthMacroAccepts len n s.span
    then 0xd0 else 0x104) after at run
  by_cases ok : n ≤ 255 ∧ ext4RecordLengthMacroAccepts len n s.span
  · rw [ite_eq_left ok] at run ⊢
    have geometry := ok.2
    unfold GuardState.span at geometry
    rw [input.size] at geometry
    have small := input.small
    rw [input.size] at small
    have body := (acceptedBodyBounds m s.block s.r10 n ok.1 small input.endAddr geometry).1
    have rax : after.rax = n := (value ok.1).symm
    have bound : n < word32Modulus := by unfold word32Modulus; omega
    obtain ⟨lastAx, lastCf, lastZf, last⟩ :=
      activeEntrySteps m after s.r10 n rfl rax bound body input.endAddr
    have full := run.trans last
    change Steps m 0x6b s
      (if ext4ActiveInstructions m.bytes s.r10 s.rcx n then 0xfc else 0x104)
      (s.scratch lastAx bx (m.base + s.r10) (if n ≤ 255 then len else s.r12)
        lastCf lastZf) at full
    rw [ite_eq_left ok.1] at full
    by_cases active : ext4ActiveInstructions m.bytes s.r10 s.rcx n
    · rw [ite_eq_left active] at full ⊢
      exact .accept full
    · rw [ite_eq_right active] at full ⊢
      exact .reject full
  · rw [ite_eq_right ok] at run ⊢
    exact .reject run

/-- Execute the actual ADD R10D,R12D and negative-displacement near JMP.
The caller establishes progress and the nonwrapping sum from the parser. -/
theorem advanceSteps (m : HeaderMemory) (s : GuardState)
    (positive : 0 < s.r12) (bound : s.r10 + s.r12 < word32Modulus) :
    Steps m 0xfc s 0x5b
      { s with r10 := s.r10 + s.r12, carry := false, zero := false } := by
  have f : fetch 0xfc = some ⟨0xfc, .addR10dR12d⟩ := by decide +kernel
  have j : fetch 0xff = some ⟨0xff, .jmp 0x5b⟩ := by decide +kernel
  have inc : executeValidatorAt m 0xfc s =
      some (0xff, { s with r10 := s.r10 + s.r12, carry := false, zero := false }) := by
    simp [executeValidatorAt, f, executeValidatorScalar, Line.after, Line.bytes, Op.encode,
      Nat.mod_eq_of_lt (by omega : s.r10 < word32Modulus),
      Nat.mod_eq_of_lt (by omega : s.r12 < word32Modulus), Nat.mod_eq_of_lt bound,
      show ¬ word32Modulus ≤ s.r10 + s.r12 by omega, show s.r12 ≠ 0 by omega]
  refine .cons inc (.single ?_)
  simp [executeValidatorAt, j]

/-- The control-flow contract of one record body. An early failure reaches
.bad with the cursor unchanged. Only success takes the back edge, and then
R12 holds the length. The increment preserves the next iteration's bounds. -/
def RecordStep (step : Nat → GuardState → Option (Nat × GuardState)) (s : GuardState)
    (result : Option Nat) : Prop :=
  match result with
  | none =>
      ∃ ax bx ptr len cf zf, Trace step 0x6b s 0x104 (s.scratch ax bx ptr len cf zf)
  | some len =>
      8 ≤ len ∧ s.r10 + len ≤ s.rsi ∧ s.r10 % s.block + len ≤ s.block ∧
      (s.r10 + len) % 4 = 0 ∧
      ∃ ax bx ptr, Trace step 0x6b s 0x5b
        { s.scratch ax bx ptr len false false with r10 := s.r10 + len }

theorem recordStep_refines (m : HeaderMemory) (s : GuardState)
    (input : ScanInput m s) (offset : s.r10 ≤ s.rsi) (aligned : s.r10 % 4 = 0) :
    RecordStep (executeValidatorAt m) s
      (ext4DirentInstructions m.bytes s.rsi s.block s.count s.typed s.r10) := by
  have path := recordSteps m s input offset
  cases h : ext4DirentInstructions m.bytes s.rsi s.block s.count s.typed s.r10 with
  | none =>
      rw [h] at path
      obtain ⟨ax, bx, ptr, len, c, z, run, _⟩ := path
      exact ⟨ax, bx, ptr, len, c, z, run⟩
  | some len =>
      rw [h] at path
      obtain ⟨ax, bx, ptr, r12, c, z, run, result⟩ := path
      have eq := result len rfl
      subst r12
      obtain ⟨min, stop, block, align, _⟩ :=
        ext4DirentInstructions_progress _ _ _ _ _ _ _ input.block input.small
          s.count_lt offset aligned h
      have safe : s.r10 + len < word32Modulus := by
        have := input.small
        unfold word32Modulus
        omega
      have inc := advanceSteps m (s.scratch ax bx ptr len c z)
        (by change 0 < len; omega) safe
      exact ⟨by omega, stop, block, align, ax, bx, ptr, run.trans inc⟩

/-- The actual linked trace refines the byte parser, including malformed
records. No alignment or no-wrap assumption is needed for the successor. -/
theorem linkedRecordStep_refines {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (m : HeaderMemory) (s : GuardState)
    (input : ScanInput m s) (offset : s.r10 ≤ s.rsi) (aligned : s.r10 % 4 = 0) :
    RecordStep (linkedStep kernel base m) s
      ((parseDirentAt m.bytes s.rsi s.block s.count s.typed s.r10).map DirectoryRecord.recLen) := by
  rw [linkedStep_eq linked,
    ← ext4DirentInstructions_refines _ _ _ _ _ _ input.block input.small
      s.count_lt offset aligned]
  exact recordStep_refines m s input offset aligned

end ProjectAssembly.Ext4.Validator
