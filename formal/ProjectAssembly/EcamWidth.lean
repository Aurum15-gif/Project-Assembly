import ProjectAssembly.BootRangeBytes

/-!
# `pcie_ecam_validate_physical_address` (kernel/bus/pcie_ecam_width.asm)

The complete linked function: 18 instructions, 52 bytes, every path to both
RET instructions. Unlike a hand-written interpretation of a fixed window, the
result here is computed by decoding the certified bytes and executing the
decoded instructions, then proved equal to an independent specification.

Trusted components: the decoder and the per-instruction effects below
(checked by hand against the Intel SDM), the assembler/linker byte binding
done by `tools/verify_artifacts.py`, and the absence of faults on the two
CPU_INFO reads (the ABI requires a readable CPU_INFO record when RDI is
nonzero). The model state holds only the registers and flags these
instructions read or write; the decoder rejects every other byte pattern,
so no other register can change. SF/OF/PF/AF are not modeled because no
instruction in this function reads them.
-/


-- The case-split proofs share one simp set across branches, so some
-- arguments are unused on some branches. Only this style linter is off;
-- every proof is still checked and the axiom audit still applies.
set_option linter.unusedSimpArgs false

namespace ProjectAssembly.EcamWidth

open ProjectAssembly.BootRangeBytes

/-- `objdump -d -M intel` of the assembled function, one instruction per line. -/
def listing : List (List Nat) :=
  [[0x31, 0xC0],                                  -- 0x00 xor eax,eax
   [0x48, 0x85, 0xFF],                            -- 0x02 test rdi,rdi
   [0x74, 0x2C],                                  -- 0x05 je 0x33
   [0x81, 0x7F, 0x10, 0x08, 0x00, 0x00, 0x80],    -- 0x07 cmp dword [rdi+0x10],0x80000008
   [0x72, 0x23],                                  -- 0x0e jb 0x33
   [0x0F, 0xB6, 0x4F, 0x30],                      -- 0x10 movzx ecx,byte [rdi+0x30]
   [0x83, 0xF9, 0x24],                            -- 0x14 cmp ecx,36
   [0x72, 0x1A],                                  -- 0x17 jb 0x33
   [0x83, 0xF9, 0x34],                            -- 0x19 cmp ecx,52
   [0x77, 0x15],                                  -- 0x1c ja 0x33
   [0xB8, 0x01, 0x00, 0x00, 0x00],                -- 0x1e mov eax,1
   [0x48, 0xD3, 0xE0],                            -- 0x23 shl rax,cl
   [0x48, 0x39, 0xC6],                            -- 0x26 cmp rsi,rax
   [0x73, 0x06],                                  -- 0x29 jae 0x31
   [0xB8, 0x01, 0x00, 0x00, 0x00],                -- 0x2b mov eax,1
   [0xC3],                                        -- 0x30 ret
   [0x31, 0xC0],                                  -- 0x31 xor eax,eax
   [0xC3]]                                        -- 0x33 ret

def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "EcamWidth.hex") := by
  decide +kernel

theorem image_length : image.length = 52 := by
  decide +kernel

/-! ## Decoder and semantics for the instructions this function uses -/

inductive Cond where
  | z | b | a | ae
  deriving DecidableEq

inductive Instr where
  | xorEaxEax
  | testRdiRdi
  | jcc (cond : Cond) (rel : Nat)
  | cmpDwordRdiImm (disp imm : Nat)
  | movzxEcxByteRdi (disp : Nat)
  | cmpEcxImm8 (imm : Nat)
  | movEaxImm (imm : Nat)
  | shlRaxCl
  | cmpRsiRax
  | ret
  deriving DecidableEq

def le32 (b0 b1 b2 b3 : Nat) : Nat := b0 + 256 * (b1 + 256 * (b2 + 256 * b3))

/-- Decode one instruction and its length. Only forward rel8 branches,
disp8 < 128 and imm8 < 128 are accepted, so no sign extension is needed. -/
def decode : List Nat → Option (Instr × Nat)
  | 0x31 :: 0xC0 :: _ => some (.xorEaxEax, 2)
  | 0x48 :: 0x85 :: 0xFF :: _ => some (.testRdiRdi, 3)
  | 0x48 :: 0xD3 :: 0xE0 :: _ => some (.shlRaxCl, 3)
  | 0x48 :: 0x39 :: 0xC6 :: _ => some (.cmpRsiRax, 3)
  | 0x74 :: d :: _ => if d < 128 then some (.jcc .z d, 2) else none
  | 0x72 :: d :: _ => if d < 128 then some (.jcc .b d, 2) else none
  | 0x77 :: d :: _ => if d < 128 then some (.jcc .a d, 2) else none
  | 0x73 :: d :: _ => if d < 128 then some (.jcc .ae d, 2) else none
  | 0x81 :: 0x7F :: disp :: i0 :: i1 :: i2 :: i3 :: _ =>
      if disp < 128 then some (.cmpDwordRdiImm disp (le32 i0 i1 i2 i3), 7) else none
  | 0x0F :: 0xB6 :: 0x4F :: disp :: _ =>
      if disp < 128 then some (.movzxEcxByteRdi disp, 4) else none
  | 0x83 :: 0xF9 :: imm :: _ => if imm < 128 then some (.cmpEcxImm8 imm, 3) else none
  | 0xB8 :: i0 :: i1 :: i2 :: i3 :: _ => some (.movEaxImm (le32 i0 i1 i2 i3), 5)
  | 0xC3 :: _ => some (.ret, 1)
  | _ => none

/-- Instruction fetch at a byte offset. Kept as its own definition so proofs
rewrite each fetch with a decoded-instruction lemma. -/
def fetch (code : List Nat) (pc : Nat) : Option (Instr × Nat) := decode (code.drop pc)

structure State where
  rax : Nat
  rcx : Nat
  rsi : Nat
  rdi : Nat
  zf : Bool
  cf : Bool
  pc : Nat
  halted : Bool
  fault : Bool

def taken (c : Cond) (s : State) : Bool :=
  match c with
  | .z => s.zf
  | .b => s.cf
  | .a => !s.cf && !s.zf
  | .ae => !s.cf

/-- One instruction. CMP sets CF/ZF from the unsigned comparison of the
zero-extended operands; MOV/XOR/MOVZX to a 32-bit register zero-extend into
the 64-bit register; SHL by CL masks the count to six bits and leaves flags
unchanged for a zero count. -/
def step (code : List Nat) (mem : ByteMemory) (s : State) : State :=
  if s.halted then s else
  match fetch code s.pc with
  | none => { s with halted := true, fault := true }
  | some (i, len) =>
    let next := s.pc + len
    match i with
    | .xorEaxEax => { s with rax := 0, zf := true, cf := false, pc := next }
    | .testRdiRdi => { s with zf := decide (s.rdi = 0), cf := false, pc := next }
    | .jcc c d => { s with pc := if taken c s then next + d else next }
    | .cmpDwordRdiImm disp imm =>
      let a := readLE mem ((s.rdi + disp) % 2 ^ 64) 4
      { s with zf := decide (a = imm), cf := decide (a < imm), pc := next }
    | .movzxEcxByteRdi disp =>
      { s with rcx := mem ((s.rdi + disp) % 2 ^ 64) % 256, pc := next }
    | .cmpEcxImm8 imm =>
      let a := s.rcx % 2 ^ 32
      { s with zf := decide (a = imm), cf := decide (a < imm), pc := next }
    | .movEaxImm imm => { s with rax := imm, pc := next }
    | .shlRaxCl =>
      let c := s.rcx % 64
      if c = 0 then { s with pc := next } else
      let r := s.rax * 2 ^ c
      { s with rax := r % 2 ^ 64, cf := decide ((r / 2 ^ 64) % 2 = 1),
               zf := decide (r % 2 ^ 64 = 0), pc := next }
    | .cmpRsiRax => { s with zf := decide (s.rsi = s.rax), cf := decide (s.rsi < s.rax), pc := next }
    | .ret => { s with halted := true }

def run (code : List Nat) (mem : ByteMemory) : Nat → State → State
  | 0, s => s
  | n + 1, s => run code mem n (step code mem s)

def entry (rdi rsi rax rcx : Nat) (zf cf : Bool) : State :=
  { rax := rax, rcx := rcx, rsi := rsi, rdi := rdi, zf := zf, cf := cf,
    pc := 0, halted := false, fault := false }

/-! ## Specification -/

/-- The documented ABI: zero for a null or pre-0x80000008 CPU_INFO record or
for a MAXPHYADDR outside 36..52, otherwise one exactly when the candidate is
below 2^MAXPHYADDR. -/
def spec (mem : ByteMemory) (rdi rsi : Nat) : Nat :=
  if rdi = 0 then 0
  else if readLE mem ((rdi + 16) % 2 ^ 64) 4 < 0x80000008 then 0
  else
    let w := mem ((rdi + 48) % 2 ^ 64) % 256
    if w < 36 then 0
    else if 52 < w then 0
    else if rsi < 2 ^ w then 1 else 0

/-! ## Decoding the certified bytes -/

theorem decode_00 : fetch image 0 = some (.xorEaxEax, 2) := by decide +kernel
theorem decode_02 : fetch image 2 = some (.testRdiRdi, 3) := by decide +kernel
theorem decode_05 : fetch image 5 = some (.jcc .z 44, 2) := by decide +kernel
theorem decode_07 : fetch image 7 = some (.cmpDwordRdiImm 16 2147483656, 7) := by decide +kernel
theorem decode_14 : fetch image 14 = some (.jcc .b 35, 2) := by decide +kernel
theorem decode_16 : fetch image 16 = some (.movzxEcxByteRdi 48, 4) := by decide +kernel
theorem decode_20 : fetch image 20 = some (.cmpEcxImm8 36, 3) := by decide +kernel
theorem decode_23 : fetch image 23 = some (.jcc .b 26, 2) := by decide +kernel
theorem decode_25 : fetch image 25 = some (.cmpEcxImm8 52, 3) := by decide +kernel
theorem decode_28 : fetch image 28 = some (.jcc .a 21, 2) := by decide +kernel
theorem decode_30 : fetch image 30 = some (.movEaxImm 1, 5) := by decide +kernel
theorem decode_35 : fetch image 35 = some (.shlRaxCl, 3) := by decide +kernel
theorem decode_38 : fetch image 38 = some (.cmpRsiRax, 3) := by decide +kernel
theorem decode_41 : fetch image 41 = some (.jcc .ae 6, 2) := by decide +kernel
theorem decode_43 : fetch image 43 = some (.movEaxImm 1, 5) := by decide +kernel
theorem decode_48 : fetch image 48 = some (.ret, 1) := by decide +kernel
theorem decode_49 : fetch image 49 = some (.xorEaxEax, 2) := by decide +kernel
theorem decode_51 : fetch image 51 = some (.ret, 1) := by decide +kernel

/-! ## The whole function -/

/-- Every path halts at one of the two RET instructions within 16
instructions, never decodes a byte outside the certified function, and
returns `spec` in RAX. -/
theorem refines_spec (mem : ByteMemory) (rdi rsi rax rcx : Nat) (zf cf : Bool) :
    (run image mem 16 (entry rdi rsi rax rcx zf cf)).halted = true ∧
      (run image mem 16 (entry rdi rsi rax rcx zf cf)).fault = false ∧
      (run image mem 16 (entry rdi rsi rax rcx zf cf)).rax = spec mem rdi rsi := by
  unfold spec
  by_cases h0 : rdi = 0
  · subst h0
    simp [run, step, entry, taken, decode_00, decode_02, decode_05, decode_51]
  · by_cases h1 : readLE mem ((rdi + 16) % 2 ^ 64) 4 < 2147483656
    · simp [run, step, entry, taken, decode_00, decode_02, decode_05, decode_07,
        decode_14, decode_51, h0, h1]
    · obtain ⟨w, hw⟩ : ∃ w, mem ((rdi + 48) % 2 ^ 64) % 256 = w := ⟨_, rfl⟩
      have byte : w < 256 := by rw [← hw]; exact Nat.mod_lt _ (by decide)
      have w32 : w % 2 ^ 32 = w := Nat.mod_eq_of_lt (by omega)
      by_cases h2 : w < 36
      · simp [run, step, entry, taken, decode_00, decode_02, decode_05, decode_07,
          decode_14, decode_16, decode_20, decode_23, decode_51, h0, h1, hw, w32, h2]
      · by_cases h3 : 52 < w
        · have notLt52 : ¬ w < 52 := by omega
          have not52 : ¬ w = 52 := by omega
          simp [run, step, entry, taken, decode_00, decode_02, decode_05, decode_07,
            decode_14, decode_16, decode_20, decode_23, decode_25, decode_28, decode_51,
            h0, h1, hw, w32, h2, h3, notLt52, not52]
        · have w64 : w % 64 = w := Nat.mod_eq_of_lt (by omega)
          have wNonzero : ¬ w = 0 := by omega
          have pow64 : 2 ^ w < 2 ^ 64 := Nat.pow_lt_pow_right (by decide) (by omega)
          have powMod : 2 ^ w % 2 ^ 64 = 2 ^ w := Nat.mod_eq_of_lt pow64
          have powDiv : 2 ^ w / 2 ^ 64 = 0 := Nat.div_eq_of_lt pow64
          by_cases e : w = 52
          · have notLt52 : ¬ w < 52 := by omega
            by_cases below : rsi < 2 ^ w
            · have lit : rsi < 4503599627370496 := by rw [e] at below; exact below
              have nge : ¬ 4503599627370496 ≤ rsi := by omega
              simp [run, step, entry, taken, decode_00, decode_02, decode_05, decode_07,
                decode_14, decode_16, decode_20, decode_23, decode_25, decode_28,
                decode_30, decode_35, decode_38, decode_41, decode_43, decode_48,
                h0, h1, hw, w32, h2, h3, e, notLt52, w64, wNonzero, powMod, powDiv, below,
                lit, nge]
            · have lit : ¬ rsi < 4503599627370496 := by rw [e] at below; exact below
              have ge : 4503599627370496 ≤ rsi := by omega
              simp [run, step, entry, taken, decode_00, decode_02, decode_05, decode_07,
                decode_14, decode_16, decode_20, decode_23, decode_25, decode_28,
                decode_30, decode_35, decode_38, decode_41, decode_49, decode_51,
                h0, h1, hw, w32, h2, h3, e, notLt52, w64, wNonzero, powMod, powDiv, below,
                lit, ge]
          · have lt52 : w < 52 := by omega
            by_cases below : rsi < 2 ^ w
            · simp [run, step, entry, taken, decode_00, decode_02, decode_05, decode_07,
                decode_14, decode_16, decode_20, decode_23, decode_25, decode_28,
                decode_30, decode_35, decode_38, decode_41, decode_43, decode_48,
                h0, h1, hw, w32, h2, h3, e, lt52, w64, wNonzero, powMod, powDiv, below]
            · simp [run, step, entry, taken, decode_00, decode_02, decode_05, decode_07,
                decode_14, decode_16, decode_20, decode_23, decode_25, decode_28,
                decode_30, decode_35, decode_38, decode_41, decode_49, decode_51,
                h0, h1, hw, w32, h2, h3, e, lt52, w64, wNonzero, powMod, powDiv, below]

/-! ## Binding to the linked kernel -/

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 52 = image

/-- The linked function, executed from its own 52 bytes, refines `spec`. -/
theorem linked_refines_spec {kernel : List Nat} {offset : Nat} (linked : Linked kernel offset)
    (mem : ByteMemory) (rdi rsi rax rcx : Nat) (zf cf : Bool) :
    (run ((kernel.drop offset).take 52) mem 16 (entry rdi rsi rax rcx zf cf)).halted = true ∧
      (run ((kernel.drop offset).take 52) mem 16 (entry rdi rsi rax rcx zf cf)).fault = false ∧
      (run ((kernel.drop offset).take 52) mem 16 (entry rdi rsi rax rcx zf cf)).rax =
        spec mem rdi rsi := by
  rw [linked.bytes]
  exact refines_spec mem rdi rsi rax rcx zf cf

end ProjectAssembly.EcamWidth
