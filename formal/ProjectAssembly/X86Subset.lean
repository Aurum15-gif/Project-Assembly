import ProjectAssembly.BootRangeByteStack

/-!
# A small decoded x86-64 subset shared by whole-function proofs

Register-only instructions (REX.W forms reach all sixteen registers),
forward rel8 conditional branches and RET. A proof certifies a function's
exact bytes, then runs `run` over those bytes: the decoder rejects every byte
pattern it does not model, so an unmodeled instruction ends in `fault`.

Trusted: the decoder and the instruction effects below, checked by hand
against the Intel SDM. Only ZF and CF are modeled; SF/OF/PF/AF are not, so a
function whose branches read them cannot be proved with this module.
Register numbers: 0 RAX, 1 RCX, 2 RDX, 3 RBX, 4 RSP, 5 RBP, 6 RSI, 7 RDI.
-/

namespace ProjectAssembly.X86Subset

open ProjectAssembly.BootRangeBytes

def W64 : Nat := 2 ^ 64
def W32 : Nat := 2 ^ 32

inductive Cond where
  | z | nz | b | a | ae | be | always
  deriving DecidableEq

inductive Instr where
  | cmpR32Imm8 (r imm : Nat)      -- 83 /7 ib, mod=11, imm < 128
  | cmpR64R64 (dst src : Nat)     -- REX.W 39 /r, mod=11
  | movR64R64 (dst src : Nat)     -- REX.W 89 /r, mod=11
  | movR32Imm (r imm : Nat)       -- B8+r id
  | subR32R32 (dst src : Nat)     -- 29 /r, mod=11
  | xorR32R32 (dst src : Nat)     -- 31 /r, mod=11
  | shlR64Cl (r : Nat)            -- REX.W D3 /4, mod=11
  | sarR64Cl (r : Nat)            -- REX.W D3 /7, mod=11
  | addR64R64 (dst src : Nat)     -- REX.W 01 /r, mod=11
  | testR64R64 (dst src : Nat)    -- REX.W 85 /r, mod=11
  | subR64R64 (dst src : Nat)     -- REX.W 29 /r, mod=11
  | testR64Imm (dst imm : Nat)    -- REX.W F7 /0 id, mod=11, sign-extended
  | movR64Imm (r imm : Nat)       -- REX.W C7 /0 id, mod=11, sign-extended
  | incR64 (r : Nat)              -- REX.W FF /0, mod=11
  | decR64 (r : Nat)              -- REX.W FF /1, mod=11
  | shrR64Cl (r : Nat)            -- REX.W D3 /5, mod=11
  | movR32R32 (dst src : Nat)     -- 89 /r, mod=11
  | testR32R32 (dst src : Nat)    -- [REX] 85 /r, mod=11
  | orR32R32 (dst src : Nat)      -- 09 /r, mod=11
  | setzR8 (r : Nat)              -- 0F 94 /0, mod=11, r < 4 (AL/CL/DL/BL)
  | addR8Mem (r b : Nat)          -- 02 /r, mod=00: ADD r8, byte [b] (r < 4, b ∉ {4, 5})
  | decR32 (r : Nat)              -- FF /1, mod=11
  | loadR64 (dst base disp : Nat)  -- REX.W 8B /r, memory: dst ← qword [base+disp]
  | storeR64 (base disp src : Nat) -- REX.W 89 /r, memory: qword [base+disp] ← src
  | leaR64 (dst base disp : Nat)   -- REX.W 8D /r: dst ← base+disp
  | loadR32 (dst base disp : Nat)  -- 8B /r, memory, zero-extended
  | storeR32 (base disp src : Nat) -- 89 /r, memory
  | addR64Imm (r v : Nat)          -- REX.W 83 /0 ib, mod=11, sign-extended
  | subR64Imm (r v : Nat)          -- REX.W 83 /5 ib, mod=11, sign-extended
  | cmpR64Imm (r v : Nat)          -- REX.W 83 /7 ib, mod=11, sign-extended
  | jcc32 (c : Cond) (rel : Nat)   -- 0F 8x cd; offsets taken mod 2^32
  | cmpMImm (base disp imm width : Nat) -- [REX.W] 83 /7 mem ib: width 4 or 8 bytes
  | cmpR32Imm32 (r imm : Nat)            -- 81 /7 id, mod=11
  | cmpM32R32 (base disp src : Nat)      -- 39 /r, memory: cmp dword [base+disp], r32
  | pushImm (v : Nat)             -- 6A ib / 68 id, sign-extended
  | jmpRel32 (rel : Nat)          -- E9 cd; offsets are taken mod 2^32
  | push (r : Nat)                -- 50+r
  | pop (r : Nat)                 -- 58+r
  | jcc (c : Cond) (rel : Nat)    -- 7x rel8, forward only
  | ret                           -- C3
  deriving DecidableEq

/-- Sign-extend an 8-bit displacement or immediate to 64 bits. -/
def sext8 (d : Nat) : Nat := if d < 128 then d else d + (2 ^ 64 - 256)

/-- Sign-extend an imm32 to 64 bits. -/
def sext32 (imm : Nat) : Nat := if imm < 2 ^ 31 then imm else imm + (2 ^ 64 - 2 ^ 32)

def le32 (b0 b1 b2 b3 : Nat) : Nat := b0 + 256 * (b1 + 256 * (b2 + 256 * b3))

/-- ModRM fields for a register-direct operand (mod = 11). -/
def modrmReg (m : Nat) : Nat := (m / 8) % 8
def modrmRm (m : Nat) : Nat := m % 8
def isRegDirect (m : Nat) : Bool := decide (192 ≤ m ∧ m < 256)

/-- A ModRM memory operand without SIB or RIP-relative addressing:
[base], [base+disp8] or [base+disp32]. Returns the base register (with
REX.B), the sign-extended displacement and the number of displacement bytes. -/
def memOperand (m : Nat) (rest : List Nat) (bExt : Nat) : Option (Nat × Nat × Nat) :=
  let md := m / 64
  let rm := m % 8
  if rm = 4 then none
  else if md = 0 then (if rm = 5 then none else some (rm + bExt, 0, 0))
  else if md = 1 then
    match rest with
    | d :: _ => some (rm + bExt, sext8 d, 1)
    | _ => none
  else if md = 2 then
    match rest with
    | d0 :: d1 :: d2 :: d3 :: _ => some (rm + bExt, sext32 (le32 d0 d1 d2 d3), 4)
    | _ => none
  else none

/-- REX.W-prefixed register-direct forms. REX.R extends the ModRM reg field
and REX.B the r/m field, giving registers 0..15. -/
def decodeRex (rex op m : Nat) (rest : List Nat) : Option (Instr × Nat) :=
  let r := modrmReg m + 8 * ((rex / 4) % 2)
  let b := modrmRm m + 8 * (rex % 2)
  if 0x50 ≤ op ∧ op < 0x58 ∧ rex = 0x41 then some (.push (op - 0x50 + 8), 2)
  else if 0x58 ≤ op ∧ op < 0x60 ∧ rex = 0x41 then some (.pop (op - 0x58 + 8), 2)
  else if 0xB8 ≤ op ∧ op < 0xC0 ∧ (rex / 8) % 2 = 0 then
    match rest with
    | i1 :: i2 :: i3 :: _ => some (.movR32Imm (op - 0xB8 + 8 * (rex % 2)) (le32 m i1 i2 i3), 6)
    | _ => none
  else if !(isRegDirect m) then
    if (rex / 8) % 2 = 1 ∧ op = 0x83 ∧ modrmReg m = 7 then
      match memOperand m rest (8 * (rex % 2)) with
      | some (base, disp, extra) =>
        match rest.drop extra with
        | v :: _ => some (.cmpMImm base disp (sext8 v) 8, 4 + extra)
        | _ => none
      | none => none
    else if (rex / 8) % 2 = 1 ∧ (op = 0x8B ∨ op = 0x89 ∨ op = 0x8D) then
      match memOperand m rest (8 * (rex % 2)) with
      | some (base, disp, extra) =>
        if op = 0x8B then some (.loadR64 r base disp, 3 + extra)
        else if op = 0x89 then some (.storeR64 base disp r, 3 + extra)
        else some (.leaR64 r base disp, 3 + extra)
      | none => none
    else none
  else if (rex / 8) % 2 = 0 then
    if op = 0x85 then some (.testR32R32 b r, 3) else none
  else if op = 0x39 then some (.cmpR64R64 b r, 3)
  else if op = 0x89 then some (.movR64R64 b r, 3)
  else if op = 0x01 then some (.addR64R64 b r, 3)
  else if op = 0x29 then some (.subR64R64 b r, 3)
  else if op = 0x85 then some (.testR64R64 b r, 3)
  else if op = 0xD3 ∧ modrmReg m = 4 then some (.shlR64Cl b, 3)
  else if op = 0xD3 ∧ modrmReg m = 5 then some (.shrR64Cl b, 3)
  else if op = 0xD3 ∧ modrmReg m = 7 then some (.sarR64Cl b, 3)
  else if op = 0xFF ∧ modrmReg m = 0 then some (.incR64 b, 3)
  else if op = 0xFF ∧ modrmReg m = 1 then some (.decR64 b, 3)
  else if op = 0x83 then
    match rest with
    | v :: _ =>
      if modrmReg m = 0 then some (.addR64Imm b (sext8 v), 4)
      else if modrmReg m = 5 then some (.subR64Imm b (sext8 v), 4)
      else if modrmReg m = 7 then some (.cmpR64Imm b (sext8 v), 4)
      else none
    | _ => none
  else match rest with
    | i0 :: i1 :: i2 :: i3 :: _ =>
      if op = 0xF7 ∧ modrmReg m = 0 then some (.testR64Imm b (le32 i0 i1 i2 i3), 7)
      else if op = 0xC7 ∧ modrmReg m = 0 then some (.movR64Imm b (le32 i0 i1 i2 i3), 7)
      else none
    | _ => none

/-- Instructions without a REX prefix, on the eight legacy registers. -/
def decodeLegacy : List Nat → Option (Instr × Nat)
  | 0x83 :: m :: rest =>
      if isRegDirect m then
        match rest with
        | imm :: _ =>
          if modrmReg m = 7 ∧ imm < 128 then some (.cmpR32Imm8 (modrmRm m) imm, 3) else none
        | _ => none
      else if modrmReg m = 7 then
        match memOperand m rest 0 with
        | some (base, disp, extra) =>
          match rest.drop extra with
          | v :: _ => some (.cmpMImm base disp (sext8 v) 4, 3 + extra)
          | _ => none
        | none => none
      else none
  | 0x29 :: m :: _ =>
      if isRegDirect m then some (.subR32R32 (modrmRm m) (modrmReg m), 2) else none
  | 0x39 :: m :: rest =>
      if isRegDirect m then none
      else match memOperand m rest 0 with
        | some (base, disp, extra) => some (.cmpM32R32 base disp (modrmReg m), 2 + extra)
        | none => none
  | 0x81 :: m :: i0 :: i1 :: i2 :: i3 :: _ =>
      if isRegDirect m ∧ modrmReg m = 7 then some (.cmpR32Imm32 (modrmRm m) (le32 i0 i1 i2 i3), 6)
      else none
  | 0x89 :: m :: rest =>
      if isRegDirect m then some (.movR32R32 (modrmRm m) (modrmReg m), 2)
      else match memOperand m rest 0 with
        | some (base, disp, extra) => some (.storeR32 base disp (modrmReg m), 2 + extra)
        | none => none
  | 0x8B :: m :: rest =>
      if isRegDirect m then some (.movR32R32 (modrmReg m) (modrmRm m), 2)
      else match memOperand m rest 0 with
        | some (base, disp, extra) => some (.loadR32 (modrmReg m) base disp, 2 + extra)
        | none => none
  | 0x02 :: m :: _ =>
      if m < 64 ∧ modrmReg m < 4 ∧ modrmRm m ≠ 4 ∧ modrmRm m ≠ 5 then
        some (.addR8Mem (modrmReg m) (modrmRm m), 2) else none
  | 0xFF :: m :: _ =>
      if isRegDirect m ∧ modrmReg m = 1 then some (.decR32 (modrmRm m), 2) else none
  | 0x09 :: m :: _ =>
      if isRegDirect m then some (.orR32R32 (modrmRm m) (modrmReg m), 2) else none
  | 0x0F :: op :: i0 :: i1 :: i2 :: i3 :: _ =>
      let rel := le32 i0 i1 i2 i3
      if op = 0x84 then some (.jcc32 .z rel, 6)
      else if op = 0x85 then some (.jcc32 .nz rel, 6)
      else if op = 0x82 then some (.jcc32 .b rel, 6)
      else if op = 0x83 then some (.jcc32 .ae rel, 6)
      else if op = 0x86 then some (.jcc32 .be rel, 6)
      else if op = 0x87 then some (.jcc32 .a rel, 6)
      else if op = 0x94 ∧ isRegDirect i0 ∧ modrmReg i0 = 0 ∧ modrmRm i0 < 4 then
        some (.setzR8 (modrmRm i0), 3)
      else none
  | 0x0F :: 0x94 :: m :: _ =>
      if isRegDirect m ∧ modrmReg m = 0 ∧ modrmRm m < 4 then some (.setzR8 (modrmRm m), 3) else none
  | 0x85 :: m :: _ =>
      if isRegDirect m then some (.testR32R32 (modrmRm m) (modrmReg m), 2) else none
  | 0x31 :: m :: _ =>
      if isRegDirect m then some (.xorR32R32 (modrmRm m) (modrmReg m), 2) else none
  | 0x74 :: d :: _ => some (.jcc .z d, 2)
  | 0x75 :: d :: _ => some (.jcc .nz d, 2)
  | 0x72 :: d :: _ => some (.jcc .b d, 2)
  | 0x77 :: d :: _ => some (.jcc .a d, 2)
  | 0x73 :: d :: _ => some (.jcc .ae d, 2)
  | 0x76 :: d :: _ => some (.jcc .be d, 2)
  | 0xEB :: d :: _ => some (.jcc .always d, 2)
  | 0x6A :: v :: _ => some (.pushImm (if v < 128 then v else v + (2 ^ 64 - 256)), 2)
  | 0x68 :: i0 :: i1 :: i2 :: i3 :: _ => some (.pushImm (sext32 (le32 i0 i1 i2 i3)), 5)
  | 0xE9 :: i0 :: i1 :: i2 :: i3 :: _ => some (.jmpRel32 (le32 i0 i1 i2 i3), 5)
  | 0xC3 :: _ => some (.ret, 1)
  | b :: rest =>
      if 0x50 ≤ b ∧ b < 0x58 then some (.push (b - 0x50), 1)
      else if 0x58 ≤ b ∧ b < 0x60 then some (.pop (b - 0x58), 1)
      else match rest with
        | i0 :: i1 :: i2 :: i3 :: _ =>
          if 0xB8 ≤ b ∧ b < 0xC0 then some (.movR32Imm (b - 0xB8) (le32 i0 i1 i2 i3), 5) else none
        | _ => none
  | _ => none

def decode (bytes : List Nat) : Option (Instr × Nat) :=
  match bytes with
  | p :: op :: m :: rest => if 0x40 ≤ p ∧ p < 0x50 then decodeRex p op m rest else decodeLegacy bytes
  | _ => decodeLegacy bytes

/-- Instruction fetch at a byte offset, kept as its own definition so proofs
rewrite each fetch with a decoded-instruction lemma. -/
def fetch (code : List Nat) (pc : Nat) : Option (Instr × Nat) := decode (code.drop pc)

/-- One little-endian byte memory serves PUSH/POP (8-byte stores and loads
at RSP) and every memory operand, so stack and data accesses alias exactly
as they do on the CPU. -/
structure State where
  reg : Nat → Nat
  mem : ByteMemory := fun _ => 0
  zf : Bool
  cf : Bool
  pc : Nat
  halted : Bool
  fault : Bool
  /-- Set when control leaves the certified bytes through a jump: a tail
  transfer to another function, not a fault. -/
  exited : Bool := false

def setReg (f : Nat → Nat) (r v : Nat) : Nat → Nat :=
  fun i => if i = r then v else f i

def taken (c : Cond) (s : State) : Bool :=
  match c with
  | .z => s.zf
  | .nz => !s.zf
  | .b => s.cf
  | .a => !s.cf && !s.zf
  | .ae => !s.cf
  | .be => s.cf || s.zf
  | .always => true

/-- Arithmetic right shift of a 64-bit value by 0 < c < 64. -/
def sar64 (v c : Nat) : Nat :=
  if v < 2 ^ 63 then v / 2 ^ c else v / 2 ^ c + (2 ^ 64 - 2 ^ (64 - c))

/-- One instruction. 32-bit destinations zero-extend. CMP and SUB set ZF/CF
from the unsigned comparison of the masked operands. Shifts by CL mask the
count to six bits and leave flags unchanged for a zero count; otherwise CF is
the last bit shifted out and ZF reflects the result. -/
def step (code : List Nat) (s : State) : State :=
  if s.halted then s else
  match fetch code s.pc with
  | none =>
    if code.length ≤ s.pc then { s with halted := true, exited := true }
    else { s with halted := true, fault := true }
  | some (i, len) =>
    let next := s.pc + len
    match i with
    | .cmpR32Imm8 r imm =>
      let a := s.reg r % W32
      { s with zf := decide (a = imm), cf := decide (a < imm), pc := next }
    | .cmpR64R64 dst src =>
      let a := s.reg dst % W64
      let b := s.reg src % W64
      { s with zf := decide (a = b), cf := decide (a < b), pc := next }
    | .movR64R64 dst src => { s with reg := setReg s.reg dst (s.reg src % W64), pc := next }
    | .movR32Imm r imm => { s with reg := setReg s.reg r imm, pc := next }
    | .subR32R32 dst src =>
      let a := s.reg dst % W32
      let b := s.reg src % W32
      let res := (a + W32 - b) % W32
      { s with reg := setReg s.reg dst res, zf := decide (res = 0), cf := decide (a < b), pc := next }
    | .xorR32R32 dst src =>
      let res := if dst = src then 0 else (s.reg dst % W32) ^^^ (s.reg src % W32)
      { s with reg := setReg s.reg dst res, zf := decide (res = 0), cf := false, pc := next }
    | .shlR64Cl r =>
      let c := s.reg 1 % 64
      if c = 0 then { s with pc := next } else
      let full := (s.reg r % W64) * 2 ^ c
      let res := full % W64
      { s with reg := setReg s.reg r res, cf := decide ((full / W64) % 2 = 1),
               zf := decide (res = 0), pc := next }
    | .sarR64Cl r =>
      let c := s.reg 1 % 64
      if c = 0 then { s with pc := next } else
      let v := s.reg r % W64
      let res := sar64 v c
      { s with reg := setReg s.reg r res, cf := decide ((v / 2 ^ (c - 1)) % 2 = 1),
               zf := decide (res = 0), pc := next }
    | .addR64R64 dst src =>
      let sum := s.reg dst % W64 + s.reg src % W64
      { s with reg := setReg s.reg dst (sum % W64), cf := decide (W64 ≤ sum),
               zf := decide (sum % W64 = 0), pc := next }
    | .testR64R64 dst src =>
      let res := if dst = src then s.reg dst % W64 else (s.reg dst % W64) &&& (s.reg src % W64)
      { s with zf := decide (res = 0), cf := false, pc := next }
    | .subR64R64 dst src =>
      let a := s.reg dst % W64
      let b := s.reg src % W64
      let res := (a + W64 - b) % W64
      { s with reg := setReg s.reg dst res, zf := decide (res = 0), cf := decide (a < b), pc := next }
    | .testR64Imm dst imm =>
      let res := (s.reg dst % W64) &&& sext32 imm
      { s with zf := decide (res = 0), cf := false, pc := next }
    | .movR64Imm r imm => { s with reg := setReg s.reg r (sext32 imm), pc := next }
    | .incR64 r =>
      let res := (s.reg r % W64 + 1) % W64
      { s with reg := setReg s.reg r res, zf := decide (res = 0), pc := next }
    | .decR64 r =>
      let res := (s.reg r % W64 + W64 - 1) % W64
      { s with reg := setReg s.reg r res, zf := decide (res = 0), pc := next }
    | .shrR64Cl r =>
      -- A zero count leaves the value (v / 2^0 = v) and the flags unchanged.
      let c := s.reg 1 % 64
      let v := s.reg r % W64
      let res := v / 2 ^ c
      { s with reg := setReg s.reg r res,
               cf := if c = 0 then s.cf else decide ((v / 2 ^ (c - 1)) % 2 = 1),
               zf := if c = 0 then s.zf else decide (res = 0), pc := next }
    | .movR32R32 dst src => { s with reg := setReg s.reg dst (s.reg src % W32), pc := next }
    | .testR32R32 dst src =>
      let res := if dst = src then s.reg dst % W32 else (s.reg dst % W32) &&& (s.reg src % W32)
      { s with zf := decide (res = 0), cf := false, pc := next }
    | .orR32R32 dst src =>
      let res := (s.reg dst % W32) ||| (s.reg src % W32)
      { s with reg := setReg s.reg dst res, zf := decide (res = 0), cf := false, pc := next }
    | .setzR8 r =>
      let v := s.reg r % W64
      { s with reg := setReg s.reg r (v - v % 256 + (if s.zf then 1 else 0)), pc := next }
    | .addR8Mem r b =>
      let v := s.reg r % W64
      let byte := s.mem (s.reg b % W64) % 256
      let sum := v % 256 + byte
      { s with reg := setReg s.reg r (v - v % 256 + sum % 256), zf := decide (sum % 256 = 0),
               cf := decide (256 ≤ sum), pc := next }
    | .decR32 r =>
      let res := (s.reg r % W32 + W32 - 1) % W32
      { s with reg := setReg s.reg r res, zf := decide (res = 0), pc := next }
    | .loadR64 dst base disp =>
      let addr := (s.reg base % W64 + disp) % W64
      { s with reg := setReg s.reg dst (readLE s.mem addr 8), pc := next }
    | .storeR64 base disp src =>
      let addr := (s.reg base % W64 + disp) % W64
      { s with mem := writeLE s.mem addr 8 (s.reg src % W64), pc := next }
    | .leaR64 dst base disp =>
      { s with reg := setReg s.reg dst ((s.reg base % W64 + disp) % W64), pc := next }
    | .loadR32 dst base disp =>
      let addr := (s.reg base % W64 + disp) % W64
      { s with reg := setReg s.reg dst (readLE s.mem addr 4), pc := next }
    | .storeR32 base disp src =>
      let addr := (s.reg base % W64 + disp) % W64
      { s with mem := writeLE s.mem addr 4 (s.reg src % W32), pc := next }
    | .addR64Imm r v =>
      let a := s.reg r % W64
      let sum := a + v % W64
      { s with reg := setReg s.reg r (sum % W64), cf := decide (W64 ≤ sum),
               zf := decide (sum % W64 = 0), pc := next }
    | .subR64Imm r v =>
      let a := s.reg r % W64
      let b := v % W64
      let res := (a + W64 - b) % W64
      { s with reg := setReg s.reg r res, cf := decide (a < b), zf := decide (res = 0), pc := next }
    | .cmpR64Imm r v =>
      let a := s.reg r % W64
      let b := v % W64
      { s with cf := decide (a < b), zf := decide (a = b), pc := next }
    | .cmpMImm base disp imm width =>
      let addr := (s.reg base % W64 + disp) % W64
      let a := readLE s.mem addr width
      let b := imm % 2 ^ (8 * width)
      { s with zf := decide (a = b), cf := decide (a < b), pc := next }
    | .cmpR32Imm32 r imm =>
      let a := s.reg r % W32
      { s with zf := decide (a = imm), cf := decide (a < imm), pc := next }
    | .cmpM32R32 base disp src =>
      let a := readLE s.mem ((s.reg base % W64 + disp) % W64) 4
      let b := s.reg src % W32
      { s with zf := decide (a = b), cf := decide (a < b), pc := next }
    | .jcc32 c rel => { s with pc := if taken c s then (next + rel) % 2 ^ 32 else next }
    | .pushImm v =>
      let sp := (s.reg 4 % W64 + W64 - 8) % W64
      { s with mem := writeLE s.mem sp 8 v, reg := setReg s.reg 4 sp, pc := next }
    | .jmpRel32 rel => { s with pc := (next + rel) % 2 ^ 32 }
    | .push r =>
      let sp := (s.reg 4 % W64 + W64 - 8) % W64
      { s with mem := writeLE s.mem sp 8 (s.reg r % W64), reg := setReg s.reg 4 sp, pc := next }
    | .pop r =>
      let sp := s.reg 4 % W64
      { s with reg := setReg (setReg s.reg r (readLE s.mem sp 8)) 4 ((sp + 8) % W64), pc := next }
    | .jcc c d =>
      -- rel8 is signed: bytes 128..255 jump backwards by 256 - d.
      { s with pc := if taken c s then (if d < 128 then next + d else next + d - 256) else next }
    | .ret => { s with halted := true }

def run (code : List Nat) : Nat → State → State
  | 0, s => s
  | n + 1, s => run code n (step code s)

def entry (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory := fun _ => 0) : State :=
  { reg := reg, mem := mem, zf := zf, cf := cf, pc := 0, halted := false, fault := false }

@[simp] theorem mod_W64_lt (x : Nat) : x % W64 < 18446744073709551616 :=
  Nat.mod_lt _ (by decide)

/-- Little-endian reads of byte-valued memory stay within their width. -/
theorem readLE_lt (m : ByteMemory) (h : ∀ a, m a < 256) :
    ∀ (w a : Nat), readLE m a w < 256 ^ w
  | 0, a => by simp [readLE]
  | w + 1, a => by
    simp only [readLE]
    rw [Nat.pow_succ]
    have h1 := readLE_lt m h w (a + 1)
    have h2 := h a
    omega

/-- An 8-byte push followed by an 8-byte load of the same slot. -/
theorem read_pushed (m : ByteMemory) (sp v : Nat) (hv : v < 18446744073709551616) :
    readLE (writeLE m sp 8 v) sp 8 = v :=
  ProjectAssembly.BootRangeByteStack.readLE_writeLE m sp 8 v (by simpa using hv)

/-- A later push to a disjoint 8-byte slot leaves an earlier slot intact. -/
theorem read_under (m : ByteMemory) (a b v : Nat)
    (disjoint : a + 8 ≤ b ∨ b + 8 ≤ a) :
    readLE (writeLE m b 8 v) a 8 = readLE m a 8 := by
  apply readLE_congr
  intro x lo hi
  exact writeLE_outside m b 8 v x (by omega)

end ProjectAssembly.X86Subset
