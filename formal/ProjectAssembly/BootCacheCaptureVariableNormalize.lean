import ProjectAssembly.BootCacheCaptureVariableRead
import ProjectAssembly.BootSection

namespace ProjectAssembly.BootCacheCaptureVariableNormalize

open ProjectAssembly.BootCachePat (signedTarget)

def word32 : Nat := 2 ^ 32
def word64 : Nat := 2 ^ 64
def pageSize : Nat := 0x1000
def inv64 (value : Nat) : Nat := word64 - 1 - value % word64

inductive Op where
  | movRaxMask | movRcxPhys | orRcxValid | notRcxMask | testRaxRcxMask | jneMaskError
  | movRaxBase | movRcxPhysBase | orRcxType | notRcxBase | testRaxRcxBase | jneBaseError
  | movEaxBase | andEaxType | cmpEaxUc | jeUc | cmpEaxWc | jeWc
  | cmpEaxWt | jeWt | cmpEaxWp | jeWp | cmpEaxWb | jneTypeError
  | movRaxMaskSize | andRaxPhys | notRax | andRaxPhysAgain | addRaxPage
  | jbSizeError | testRaxZero | jeZeroError | movRcxRax | decRcxPower
  | testRaxRcxPower | jnePowerError | notRcxCanonical | andRcxPhys
  | movRdxMask | andRdxPhys | cmpRcxRdx | jneCanonicalError
  | movR8Base | andR8Phys | movRcxRaxAlign | decRcxAlign
  | testR8RcxAlign | jneAlignError | movRdxR8 | addRdxRax
  | jbEndError | cmpRdxLimit | jaLimitError
  deriving DecidableEq, Repr

def Op.encode : Op → List Nat
  | .movRaxMask => [0x48,0x8b,0x44,0x24,0x78]
  | .movRcxPhys => [0x48,0x8b,0x4c,0x24,0x40]
  | .orRcxValid => [0x48,0x81,0xc9,0,0x08,0,0]
  | .notRcxMask => [0x48,0xf7,0xd1]
  | .testRaxRcxMask => [0x48,0x85,0xc8]
  | .jneMaskError => [0x0f,0x85,0,0,0,0]
  | .movRaxBase => [0x48,0x8b,0x44,0x24,0x70]
  | .movRcxPhysBase => [0x48,0x8b,0x4c,0x24,0x40]
  | .orRcxType => [0x48,0x81,0xc9,0xff,0,0,0]
  | .notRcxBase => [0x48,0xf7,0xd1]
  | .testRaxRcxBase => [0x48,0x85,0xc8]
  | .jneBaseError => [0x0f,0x85,0,0,0,0]
  | .movEaxBase => [0x8b,0x44,0x24,0x70]
  | .andEaxType => [0x25,0xff,0,0,0]
  | .cmpEaxUc => [0x83,0xf8,0]
  | .jeUc => [0x74,0]
  | .cmpEaxWc => [0x83,0xf8,1]
  | .jeWc => [0x0f,0x84,0,0,0,0]
  | .cmpEaxWt => [0x83,0xf8,4]
  | .jeWt => [0x74,0]
  | .cmpEaxWp => [0x83,0xf8,5]
  | .jeWp => [0x74,0]
  | .cmpEaxWb => [0x83,0xf8,6]
  | .jneTypeError => [0x0f,0x85,0,0,0,0]
  | .movRaxMaskSize => [0x48,0x8b,0x44,0x24,0x78]
  | .andRaxPhys => [0x48,0x23,0x44,0x24,0x40]
  | .notRax => [0x48,0xf7,0xd0]
  | .andRaxPhysAgain => [0x48,0x23,0x44,0x24,0x40]
  | .addRaxPage => [0x48,0x05,0,0x10,0,0]
  | .jbSizeError => [0x0f,0x82,0,0,0,0]
  | .testRaxZero => [0x48,0x85,0xc0]
  | .jeZeroError => [0x0f,0x84,0,0,0,0]
  | .movRcxRax => [0x48,0x89,0xc1]
  | .decRcxPower => [0x48,0xff,0xc9]
  | .testRaxRcxPower => [0x48,0x85,0xc8]
  | .jnePowerError => [0x0f,0x85,0,0,0,0]
  | .notRcxCanonical => [0x48,0xf7,0xd1]
  | .andRcxPhys => [0x48,0x23,0x4c,0x24,0x40]
  | .movRdxMask => [0x48,0x8b,0x54,0x24,0x78]
  | .andRdxPhys => [0x48,0x23,0x54,0x24,0x40]
  | .cmpRcxRdx => [0x48,0x39,0xd1]
  | .jneCanonicalError => [0x0f,0x85,0,0,0,0]
  | .movR8Base => [0x4c,0x8b,0x44,0x24,0x70]
  | .andR8Phys => [0x4c,0x23,0x44,0x24,0x40]
  | .movRcxRaxAlign => [0x48,0x89,0xc1]
  | .decRcxAlign => [0x48,0xff,0xc9]
  | .testR8RcxAlign => [0x49,0x85,0xc8]
  | .jneAlignError => [0x0f,0x85,0,0,0,0]
  | .movRdxR8 => [0x4c,0x89,0xc2]
  | .addRdxRax => [0x48,0x01,0xc2]
  | .jbEndError => [0x0f,0x82,0,0,0,0]
  | .cmpRdxLimit => [0x48,0x3b,0x54,0x24,0x48]
  | .jaLimitError => [0x0f,0x87,0,0,0,0]

def guardListing : List Op :=
  [.movRaxMask,.movRcxPhys,.orRcxValid,.notRcxMask,.testRaxRcxMask,.jneMaskError,
   .movRaxBase,.movRcxPhysBase,.orRcxType,.notRcxBase,.testRaxRcxBase,.jneBaseError,
   .movEaxBase,.andEaxType,.cmpEaxUc,.jeUc,.cmpEaxWc,.jeWc,.cmpEaxWt,.jeWt,
   .cmpEaxWp,.jeWp,.cmpEaxWb,.jneTypeError]

def normalizationListing : List Op :=
  [.movRaxMaskSize,.andRaxPhys,.notRax,.andRaxPhysAgain,.addRaxPage,
   .jbSizeError,.testRaxZero,.jeZeroError,.movRcxRax,.decRcxPower,
   .testRaxRcxPower,.jnePowerError,.notRcxCanonical,.andRcxPhys,
   .movRdxMask,.andRdxPhys,.cmpRcxRdx,.jneCanonicalError,
   .movR8Base,.andR8Phys,.movRcxRaxAlign,.decRcxAlign,
   .testR8RcxAlign,.jneAlignError,.movRdxR8,.addRdxRax,
   .jbEndError,.cmpRdxLimit,.jaLimitError]

def listing : List Op := guardListing ++ normalizationListing
def imageLines : List (List Nat) := listing.map Op.encode
def image : List Nat := imageLines.flatten

theorem certificate_matches :
    String.ofList (imageLines.flatMap BootSection.renderLine) =
      (include_str "BootCacheCaptureVariableNormalize.hex") := by decide +kernel

theorem image_length : image.length = 229 := by decide +kernel

theorem instruction_lengths :
    imageLines.map List.length =
      [5,5,7,3,3,6,5,5,7,3,3,6,4,5,3,2,3,6,3,2,3,2,3,6,
       5,5,3,5,6,6,3,6,3,3,3,6,3,5,5,5,3,6,5,5,3,3,3,6,3,3,6,5,6] := by
  decide +kernel

structure Context where
  physMask : Nat
  physLimit : Nat
  baseRaw : Nat
  maskRaw : Nat

inductive Route where
  | continue | error | typeOk | wc | accept
  deriving DecidableEq, Repr

structure State where
  rax : Nat
  rcx : Nat
  rdx : Nat
  r8 : Nat
  zf : Bool
  cf : Bool
  route : Route
  deriving DecidableEq, Repr

def initial : State := ⟨0,0,0,0,false,false,.continue⟩

def execute (c : Context) (op : Op) (s : State) : State :=
  match op with
  | .movRaxMask => {s with rax := c.maskRaw}
  | .movRcxPhys => {s with rcx := c.physMask}
  | .orRcxValid => {s with rcx := s.rcx ||| 2048}
  | .notRcxMask => {s with rcx := inv64 s.rcx}
  | .testRaxRcxMask => {s with zf := (s.rax &&& s.rcx) == 0}
  | .jneMaskError => if s.zf then s else {s with route := .error}
  | .movRaxBase => {s with rax := c.baseRaw}
  | .movRcxPhysBase => {s with rcx := c.physMask}
  | .orRcxType => {s with rcx := s.rcx ||| 255}
  | .notRcxBase => {s with rcx := inv64 s.rcx}
  | .testRaxRcxBase => {s with zf := (s.rax &&& s.rcx) == 0}
  | .jneBaseError => if s.zf then s else {s with route := .error}
  | .movEaxBase => {s with rax := c.baseRaw % word32}
  | .andEaxType => {s with rax := s.rax % 256}
  | .cmpEaxUc => {s with zf := s.rax == 0, cf := false}
  | .jeUc => if s.zf then {s with route := .typeOk} else s
  | .cmpEaxWc => {s with zf := s.rax == 1, cf := s.rax < 1}
  | .jeWc => if s.zf then {s with route := .wc} else s
  | .cmpEaxWt => {s with zf := s.rax == 4, cf := s.rax < 4}
  | .jeWt => if s.zf then {s with route := .typeOk} else s
  | .cmpEaxWp => {s with zf := s.rax == 5, cf := s.rax < 5}
  | .jeWp => if s.zf then {s with route := .typeOk} else s
  | .cmpEaxWb => {s with zf := s.rax == 6, cf := s.rax < 6}
  | .jneTypeError => if s.zf then s else {s with route := .error}
  | .movRaxMaskSize => {s with rax := c.maskRaw}
  | .andRaxPhys => {s with rax := s.rax &&& c.physMask}
  | .notRax => {s with rax := inv64 s.rax}
  | .andRaxPhysAgain => {s with rax := s.rax &&& c.physMask}
  | .addRaxPage =>
      let total := s.rax + pageSize
      {s with rax := total % word64, cf := total >= word64}
  | .jbSizeError => if s.cf then {s with route := .error} else s
  | .testRaxZero => {s with zf := s.rax == 0}
  | .jeZeroError => if s.zf then {s with route := .error} else s
  | .movRcxRax => {s with rcx := s.rax}
  | .decRcxPower => {s with rcx := (s.rcx + word64 - 1) % word64}
  | .testRaxRcxPower => {s with zf := (s.rax &&& s.rcx) == 0}
  | .jnePowerError => if s.zf then s else {s with route := .error}
  | .notRcxCanonical => {s with rcx := inv64 s.rcx}
  | .andRcxPhys => {s with rcx := s.rcx &&& c.physMask}
  | .movRdxMask => {s with rdx := c.maskRaw}
  | .andRdxPhys => {s with rdx := s.rdx &&& c.physMask}
  | .cmpRcxRdx => {s with zf := s.rcx == s.rdx, cf := s.rcx < s.rdx}
  | .jneCanonicalError => if s.zf then s else {s with route := .error}
  | .movR8Base => {s with r8 := c.baseRaw}
  | .andR8Phys => {s with r8 := s.r8 &&& c.physMask}
  | .movRcxRaxAlign => {s with rcx := s.rax}
  | .decRcxAlign => {s with rcx := (s.rcx + word64 - 1) % word64}
  | .testR8RcxAlign => {s with zf := (s.r8 &&& s.rcx) == 0}
  | .jneAlignError => if s.zf then s else {s with route := .error}
  | .movRdxR8 => {s with rdx := s.r8}
  | .addRdxRax =>
      let total := s.rdx + s.rax
      {s with rdx := total % word64, cf := total >= word64}
  | .jbEndError => if s.cf then {s with route := .error} else s
  | .cmpRdxLimit => {s with zf := s.rdx == c.physLimit, cf := s.rdx < c.physLimit}
  | .jaLimitError => if !s.cf && !s.zf then {s with route := .error} else s

def runNormalization (c : Context) : List Op → State → State
  | [], s => {s with route := .accept}
  | op :: rest, s =>
      let next := execute c op s
      if next.route == .error then next else runNormalization c rest next

def runGuard (c : Context) : List Op → State → State
  | [], s => runNormalization c normalizationListing s
  | op :: rest, s =>
      let next := execute c op s
      match next.route with
      | .continue => runGuard c rest next
      | .typeOk => runNormalization c normalizationListing {next with route := .continue}
      | .wc => next
      | .error => next
      | .accept => next

def run (c : Context) : State := runGuard c guardListing initial

def normalizedSize (c : Context) : Nat :=
  ((inv64 (c.maskRaw &&& c.physMask)) &&& c.physMask) + pageSize
def normalizedBase (c : Context) : Nat := c.baseRaw &&& c.physMask
def normalizedEnd (c : Context) : Nat := normalizedBase c + normalizedSize c
def normalizedMask (c : Context) : Nat := inv64 (normalizedSize c - 1) &&& c.physMask

/-- Inherited capture-frame and width facts plus the exact guards in this slice. -/
structure Accepted (c : Context) : Prop where
  physMaskBound : c.physMask < word64
  physLimitBound : c.physLimit < word64
  rawBaseBound : c.baseRaw < word64
  rawMaskBound : c.maskRaw < word64
  maskReserved : c.maskRaw &&& inv64 (c.physMask ||| 2048) = 0
  baseReserved : c.baseRaw &&& inv64 (c.physMask ||| 255) = 0
  typeValid : c.baseRaw % 256 = 0 ∨ c.baseRaw % 256 = 4 ∨
    c.baseRaw % 256 = 5 ∨ c.baseRaw % 256 = 6
  sizeNoCarry : normalizedSize c < word64
  sizeNonzero : normalizedSize c ≠ 0
  sizePowerOfTwo : normalizedSize c &&& (normalizedSize c - 1) = 0
  canonicalMask : normalizedMask c = c.maskRaw &&& c.physMask
  baseAligned : normalizedBase c &&& (normalizedSize c - 1) = 0
  endNoCarry : normalizedEnd c < word64
  endWithinLimit : normalizedEnd c ≤ c.physLimit

private theorem lowByte (v : Nat) : v % word32 % 256 = v % 256 :=
  Nat.mod_mod_of_dvd v (by decide +kernel)

/-- The unsigned JA after CMP takes exactly the strict-above case. -/
private theorem above (x y : Nat) : (y ≤ x ∧ ¬ x = y) ↔ y < x := by omega

private theorem dec_word (x : Nat) (pos : x ≠ 0) (bound : x < word64) :
    (x + word64 - 1) % word64 = x - 1 := by
  rw [Nat.add_comm, Nat.add_sub_assoc (Nat.pos_of_ne_zero pos), Nat.add_mod_left]
  exact Nat.mod_eq_of_lt (by omega)

private theorem normalized_execution (c : Context) (s : State) (hs : s.route = .continue)
    (h : Accepted c) :
    let out := runNormalization c normalizationListing s
    out.route = .accept ∧ out.rax = normalizedSize c ∧
    out.r8 = normalizedBase c ∧ out.rdx = normalizedEnd c := by
  have sizeDec := dec_word _ h.sizeNonzero h.sizeNoCarry
  simp [runNormalization, normalizationListing, execute, hs, ← normalizedSize.eq_def,
    ← normalizedBase.eq_def, ← normalizedEnd.eq_def, ← normalizedMask.eq_def,
    Nat.mod_eq_of_lt h.sizeNoCarry, Nat.not_le.mpr h.sizeNoCarry,
    h.sizeNonzero, sizeDec, h.sizePowerOfTwo, h.canonicalMask, h.baseAligned,
    Nat.mod_eq_of_lt h.endNoCarry, Nat.not_le.mpr h.endNoCarry,
    above, Nat.not_lt.mpr h.endWithinLimit]

private theorem dispatch (c : Context)
    (hMask : c.maskRaw &&& inv64 (c.physMask ||| 2048) = 0)
    (hBase : c.baseRaw &&& inv64 (c.physMask ||| 255) = 0)
    (hType : c.baseRaw % 256 = 0 ∨ c.baseRaw % 256 = 4 ∨
      c.baseRaw % 256 = 5 ∨ c.baseRaw % 256 = 6) :
    ∃ s : State, s.route = .continue ∧ run c = runNormalization c normalizationListing s := by
  rcases hType with ty | ty | ty | ty <;>
    simp [run, runGuard, guardListing, execute, initial, hMask, hBase, lowByte, ty] <;>
    exact ⟨_, rfl, rfl⟩

/-- The four direct memory types fall through with the normalized range in
R8 and RDX and its non-wrapping size in RAX. WC has a separate guard. -/
theorem accepted_spec (c : Context) (h : Accepted c) :
    (run c).route = .accept ∧ (run c).rax = normalizedSize c ∧
    (run c).r8 = normalizedBase c ∧ (run c).rdx = normalizedEnd c := by
  obtain ⟨s, hs, run_eq⟩ := dispatch c h.maskReserved h.baseReserved h.typeValid
  rw [run_eq]
  exact normalized_execution c s hs h

theorem wc_type_delegates (c : Context)
    (hMask : c.maskRaw &&& inv64 (c.physMask ||| 2048) = 0)
    (hBase : c.baseRaw &&& inv64 (c.physMask ||| 255) = 0)
    (hType : c.baseRaw % 256 = 1) :
    (run c).route = .wc := by
  simp [run, runGuard, guardListing, execute, initial,
    hMask, hBase, lowByte, hType]

theorem reserved_mask_rejected (c : Context)
    (hBad : c.maskRaw &&& inv64 (c.physMask ||| 2048) ≠ 0) :
    (run c).route = .error := by
  simp [run, runGuard, guardListing, execute, initial, hBad]

theorem reserved_base_rejected (c : Context)
    (hMask : c.maskRaw &&& inv64 (c.physMask ||| 2048) = 0)
    (hBad : c.baseRaw &&& inv64 (c.physMask ||| 255) ≠ 0) :
    (run c).route = .error := by
  simp [run, runGuard, guardListing, execute, initial, hMask, hBad]

theorem unsupported_type_rejected (c : Context)
    (hMask : c.maskRaw &&& inv64 (c.physMask ||| 2048) = 0)
    (hBase : c.baseRaw &&& inv64 (c.physMask ||| 255) = 0)
    (hType : c.baseRaw % 256 ≠ 0 ∧ c.baseRaw % 256 ≠ 1 ∧
      c.baseRaw % 256 ≠ 4 ∧ c.baseRaw % 256 ≠ 5 ∧ c.baseRaw % 256 ≠ 6) :
    (run c).route = .error := by
  obtain ⟨uc, wc, wt, wp, wb⟩ := hType
  simp [run, runGuard, guardListing, execute, initial, hMask, hBase, lowByte, uc, wc, wt, wp, wb]

private theorem bad_extent (c : Context) (s : State) (hs : s.route = .continue)
    (bad : ¬ (normalizedSize c < word64 ∧ normalizedSize c ≠ 0 ∧
      normalizedSize c &&& (normalizedSize c - 1) = 0 ∧
      normalizedMask c = c.maskRaw &&& c.physMask ∧
      normalizedBase c &&& (normalizedSize c - 1) = 0 ∧
      normalizedEnd c < word64 ∧ normalizedEnd c ≤ c.physLimit)) :
    (runNormalization c normalizationListing s).route = .error := by
  by_cases size : word64 ≤ normalizedSize c
  · simp [runNormalization, normalizationListing, execute, hs, ← normalizedSize.eq_def, size]
  have sizeBound := Nat.lt_of_not_ge size
  have sizeMod := Nat.mod_eq_of_lt sizeBound
  have nonzero : normalizedSize c ≠ 0 := by
    unfold normalizedSize pageSize
    omega
  have sizeDec := dec_word _ nonzero sizeBound
  by_cases power : normalizedSize c &&& (normalizedSize c - 1) = 0
  case neg =>
    simp [runNormalization, normalizationListing, execute, hs, ← normalizedSize.eq_def,
      sizeMod, size, nonzero, sizeDec, power]
  by_cases mask : normalizedMask c = c.maskRaw &&& c.physMask
  case neg =>
    simp [runNormalization, normalizationListing, execute, hs, ← normalizedSize.eq_def,
      sizeMod, size, nonzero, sizeDec, power, ← normalizedMask.eq_def, mask]
  by_cases aligned : normalizedBase c &&& (normalizedSize c - 1) = 0
  case neg =>
    simp [runNormalization, normalizationListing, execute, hs, ← normalizedSize.eq_def,
      sizeMod, size, nonzero, sizeDec, power, ← normalizedMask.eq_def, mask,
      ← normalizedBase.eq_def, aligned]
  by_cases carry : word64 ≤ normalizedEnd c
  · simp [runNormalization, normalizationListing, execute, hs, ← normalizedSize.eq_def,
      sizeMod, size, nonzero, sizeDec, power, ← normalizedMask.eq_def, mask,
      ← normalizedBase.eq_def, aligned, ← normalizedEnd.eq_def, carry]
  have bound := Nat.lt_of_not_ge carry
  have limit : c.physLimit < normalizedEnd c :=
    Nat.lt_of_not_ge fun le => bad ⟨sizeBound, nonzero, power, mask, aligned, bound, le⟩
  simp [runNormalization, normalizationListing, execute, hs, ← normalizedSize.eq_def,
    sizeMod, size, nonzero, sizeDec, power, ← normalizedMask.eq_def, mask,
    ← normalizedBase.eq_def, aligned, ← normalizedEnd.eq_def, carry,
    Nat.mod_eq_of_lt bound, above, limit]

/-- Every non-WC failure of the stated predicates takes the MTRR error
branch, including the overflow, alignment and upper bound guards. -/
theorem rejected_spec (c : Context)
    (maskWidth : c.physMask < word64) (limitWidth : c.physLimit < word64)
    (baseWidth : c.baseRaw < word64) (rawWidth : c.maskRaw < word64)
    (nonWC : c.baseRaw % 256 ≠ 1) (bad : ¬ Accepted c) : (run c).route = .error := by
  by_cases mask : c.maskRaw &&& inv64 (c.physMask ||| 2048) = 0
  case neg => exact reserved_mask_rejected c mask
  by_cases base : c.baseRaw &&& inv64 (c.physMask ||| 255) = 0
  case neg => exact reserved_base_rejected c mask base
  by_cases ty : c.baseRaw % 256 = 0 ∨ c.baseRaw % 256 = 4 ∨
      c.baseRaw % 256 = 5 ∨ c.baseRaw % 256 = 6
  case neg => exact unsupported_type_rejected c mask base (by omega)
  obtain ⟨s, hs, run_eq⟩ := dispatch c mask base ty
  rw [run_eq]
  apply bad_extent c s hs
  rintro ⟨size, nonzero, power, canonical, aligned, carry, limit⟩
  exact bad ⟨maskWidth, limitWidth, baseWidth, rawWidth, mask, base, ty,
    size, nonzero, power, canonical, aligned, carry, limit⟩

inductive Target where
  | error | typeOk | wc
  deriving DecidableEq, Repr

structure Branch where
  offset : Nat
  width : Nat
  target : Target
  deriving DecidableEq, Repr

/-- Derive the displacement fields from the instructions being executed. -/
def branchFields : List Op → Nat → List Branch
  | [], _ => []
  | op :: rest, pc =>
    let tail := branchFields rest (pc + op.encode.length)
    match op with
    | .jeUc | .jeWt | .jeWp => ⟨pc + 1, 1, .typeOk⟩ :: tail
    | .jeWc => ⟨pc + 2, 4, .wc⟩ :: tail
    | .jneMaskError | .jneBaseError | .jneTypeError | .jbSizeError | .jeZeroError
    | .jnePowerError | .jneCanonicalError | .jneAlignError | .jbEndError | .jaLimitError =>
      ⟨pc + 2, 4, .error⟩ :: tail
    | _ => tail

def branches : List Branch := branchFields listing 0

theorem branch_fields : branches.map Branch.offset =
    [25, 54, 71, 77, 85, 90, 96, 126, 135, 150, 177, 202, 214, 225] := by
  decide +kernel

def guardBytes : Nat := (guardListing.flatMap Op.encode).length

theorem guard_length : guardBytes = 100 := by decide +kernel

def byte (raw : List Nat) (p : Nat) : Nat := (raw[p]?).getD 0
def dword (raw : List Nat) (p : Nat) : Nat :=
  byte raw p + 256 * byte raw (p+1) + 65536 * byte raw (p+2) +
    16777216 * byte raw (p+3)

def normalized (raw : List Nat) : List Nat :=
  (List.range 229).map fun i =>
    if branches.any (fun b => decide (b.offset ≤ i ∧ i < b.offset + b.width))
    then 0 else byte raw i

def window (kernel : List Nat) (entry : Nat) : List Nat :=
  (kernel.drop (entry + 69)).take 229

structure Layout where
  error : Nat
  typeOk : Nat
  wc : Nat

def branchDestinations (raw : List Nat) (start : Nat) : List Nat :=
  branches.map fun b =>
    let value := if b.width == 1 then byte raw b.offset else dword raw b.offset
    signedTarget (start + b.offset + b.width) value (2 ^ (8 * b.width))

def expectedTargets (layout : Layout) : List Nat :=
  branches.map fun b =>
    match b.target with
    | .error => layout.error
    | .typeOk => layout.typeOk
    | .wc => layout.wc

structure Linked (kernel : List Nat) (entry : Nat) (layout : Layout) : Prop where
  joinPoint : layout.typeOk = entry + 69 + guardBytes
  size : (window kernel entry).length = 229
  bytes : normalized (window kernel entry) = image
  targets : branchDestinations (window kernel entry) (entry + 69) =
    expectedTargets layout

def linkedRun (kernel : List Nat) (entry : Nat) (layout : Layout)
    (c : Context) : Option State :=
  if layout.typeOk = entry + 69 + guardBytes ∧
      (window kernel entry).length = 229 ∧
      normalized (window kernel entry) = image ∧
      branchDestinations (window kernel entry) (entry + 69) =
        expectedTargets layout then
    some (run c)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {layout : Layout}
    (linked : Linked kernel entry layout) (c : Context) :
    linkedRun kernel entry layout c = some (run c) := by
  simp [linkedRun, linked.joinPoint, linked.size, linked.bytes, linked.targets]

/-- Under the four word-width bounds, direct acceptance is equivalent to
the guard predicates. A valid WC encoding leaves for a separate handler. -/
theorem linked_accepts_iff {kernel : List Nat} {entry : Nat} {layout : Layout}
    (linked : Linked kernel entry layout) (c : Context)
    (maskWidth : c.physMask < word64) (limitWidth : c.physLimit < word64)
    (baseWidth : c.baseRaw < word64) (rawWidth : c.maskRaw < word64) :
    (linkedRun kernel entry layout c).map State.route = some .accept ↔ Accepted c := by
  rw [linked_refines linked]
  simp only [Option.map_some, Option.some.injEq]
  refine ⟨fun ok => ?_, fun h => (accepted_spec c h).1⟩
  by_cases mask : c.maskRaw &&& inv64 (c.physMask ||| 2048) = 0
  case neg => simp [reserved_mask_rejected c mask] at ok
  by_cases base : c.baseRaw &&& inv64 (c.physMask ||| 255) = 0
  case neg => simp [reserved_base_rejected c mask base] at ok
  by_cases wc : c.baseRaw % 256 = 1
  · simp [wc_type_delegates c mask base wc] at ok
  apply Classical.byContradiction
  intro bad
  simp [rejected_spec c maskWidth limitWidth baseWidth rawWidth wc bad] at ok

end ProjectAssembly.BootCacheCaptureVariableNormalize
