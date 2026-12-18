import Std

namespace ProjectAssembly.Ext4.Validator

/-!
A certificate for the relocation-free code from ext4_validate_directory
through its final RET. Offsets are relative to the exported symbol.
The encoder only knows the x86-64 operand forms used by this routine.
It has no escape for uninterpreted bytes. An independent build step checks
the emitted flat image against the same hex file.
-/

inductive Saved where
  | rbx | rbp | r12
  deriving DecidableEq, Repr

inductive Condition where
  | below | equal | notEqual | above
  deriving DecidableEq, Repr

def Condition.number : Condition → Nat
  | .below => 2
  | .equal => 4
  | .notEqual => 5
  | .above => 7

inductive Distance where
  | short | near
  deriving DecidableEq, Repr

/-- Only the fixed addressing forms used in the validator are representable.
Unsigned immediates in sign-extended positions are limited to the positive range. -/
inductive Op where
  | testRdi | cmpEdx (n : Fin 4294967296) | leaMask (addr32 : Bool)
  | testEdxEax | cmpRsi (n : Fin 2147483648) | movRaxRdi | addRaxRsi
  | cmpR8d (n : Fin 128) | push (r : Saved) | pop (r : Saved)
  | movEbp (n : Fin 4294967296) | clearR10d | cmpR10R9 | clearEbp | cmpR10Rsi
  | andEaxR10d | movEbxEdx | subEbxEax | movEaxEsi | subEaxR10d
  | cmpEbxEax | cmovaEbxEax | cmpEbx (n : Fin 128) | leaR11
  | loadNameLen | testR8d | cmpType (n : Fin 256) | cmpInodeZero
  | cmpTail (n : Fin 4294967296) | loadRecLen | cmpR12d (n : Fin 128)
  | testR12d (n : Fin 4294967296) | cmpR12dEbx | leaNameEnd
  | cmpEbxR12d | cmpInodeEcx | testEax | decEax | cmpName (n : Fin 256)
  | addR10dR12d | movEaxEbp | movEax (n : Fin 4294967296)
  | jcc (cc : Condition) (width : Distance) (target : Nat)
  | jmp (target : Nat) | ret
  deriving DecidableEq, Repr

def little32 (n : Nat) : List Nat :=
  [n % 256, n / 256 % 256, n / 65536 % 256, n / 16777216 % 256]

def Distance.modulus : Distance → Nat
  | .short => 256
  | .near => 4294967296

/-- The displacement is relative to the instruction *following* the jump. -/
def displacement (width : Distance) (after target : Nat) : Nat :=
  (width.modulus + target - after) % width.modulus

def Op.encode (pc : Nat) : Op → List Nat
  | .testRdi => [0x48,0x85,0xff]
  | .cmpEdx n => [0x81,0xfa] ++ little32 n
  | .leaMask addr32 => (if addr32 then [0x67] else []) ++ [0x8d,0x42,0xff]
  | .testEdxEax => [0x85,0xc2]
  | .cmpRsi n => [0x48,0x81,0xfe] ++ little32 n
  | .movRaxRdi => [0x48,0x89,0xf8]
  | .addRaxRsi => [0x48,0x01,0xf0]
  | .cmpR8d n => [0x41,0x83,0xf8,n]
  | .push .rbx => [0x53]
  | .push .rbp => [0x55]
  | .push .r12 => [0x41,0x54]
  | .pop .rbx => [0x5b]
  | .pop .rbp => [0x5d]
  | .pop .r12 => [0x41,0x5c]
  | .movEbp n => [0xbd] ++ little32 n
  | .clearR10d => [0x45,0x31,0xd2]
  | .cmpR10R9 => [0x4d,0x39,0xca]
  | .clearEbp => [0x31,0xed]
  | .cmpR10Rsi => [0x49,0x39,0xf2]
  | .andEaxR10d => [0x44,0x21,0xd0]
  | .movEbxEdx => [0x89,0xd3]
  | .subEbxEax => [0x29,0xc3]
  | .movEaxEsi => [0x89,0xf0]
  | .subEaxR10d => [0x44,0x29,0xd0]
  | .cmpEbxEax => [0x39,0xc3]
  | .cmovaEbxEax => [0x0f,0x47,0xd8]
  | .cmpEbx n => [0x83,0xfb,n]
  | .leaR11 => [0x4e,0x8d,0x1c,0x17]
  | .loadNameLen => [0x41,0x0f,0xb6,0x43,6]
  | .testR8d => [0x45,0x85,0xc0]
  | .cmpType n => [0x41,0x80,0x7b,7,n]
  | .cmpInodeZero => [0x41,0x83,0x3b,0]
  | .cmpTail n => [0x41,0x81,0x7b,4] ++ little32 n
  | .loadRecLen => [0x45,0x0f,0xb7,0x63,4]
  | .cmpR12d n => [0x41,0x83,0xfc,n]
  | .testR12d n => [0x41,0xf7,0xc4] ++ little32 n
  | .cmpR12dEbx => [0x41,0x39,0xdc]
  | .leaNameEnd => [0x8d,0x58,8]
  | .cmpEbxR12d => [0x44,0x39,0xe3]
  | .cmpInodeEcx => [0x41,0x39,0x0b]
  | .testEax => [0x85,0xc0]
  | .decEax => [0xff,0xc8]
  | .cmpName n => [0x41,0x80,0x7c,3,8,n]
  | .addR10dR12d => [0x45,0x01,0xe2]
  | .movEaxEbp => [0x89,0xe8]
  | .movEax n => [0xb8] ++ little32 n
  | .jcc cc .short dst => [0x70 + cc.number, displacement .short (pc+2) dst]
  | .jcc cc .near dst => [0x0f,0x80 + cc.number] ++ little32 (displacement .near (pc+6) dst)
  | .jmp dst => [0xe9] ++ little32 (displacement .near (pc+5) dst)
  | .ret => [0xc3]

structure Line where
  pc : Nat
  op : Op
  deriving DecidableEq, Repr

def Line.bytes (line : Line) := line.op.encode line.pc
def Line.after (line : Line) := line.pc + line.bytes.length

/-- Typed instructions with explicit branch targets, before relative encoding. -/
def listing : List Line := [
  ⟨0x00, .testRdi⟩, ⟨0x03, .jcc .equal .near 0x110⟩,
  ⟨0x09, .cmpEdx 1024⟩, ⟨0x0f, .jcc .below .near 0x110⟩,
  ⟨0x15, .cmpEdx 4096⟩, ⟨0x1b, .jcc .above .near 0x110⟩,
  ⟨0x21, .leaMask false⟩, ⟨0x24, .testEdxEax⟩, ⟨0x26, .jcc .notEqual .near 0x110⟩,
  ⟨0x2c, .cmpRsi 4194304⟩, ⟨0x33, .jcc .above .near 0x110⟩,
  ⟨0x39, .movRaxRdi⟩, ⟨0x3c, .addRaxRsi⟩, ⟨0x3f, .jcc .below .near 0x110⟩,
  ⟨0x45, .cmpR8d 1⟩, ⟨0x49, .jcc .above .near 0x110⟩,
  ⟨0x4f, .push .rbx⟩, ⟨0x50, .push .rbp⟩, ⟨0x51, .push .r12⟩,
  ⟨0x53, .movEbp 2⟩, ⟨0x58, .clearR10d⟩,
  -- .record and .check_end
  ⟨0x5b, .cmpR10R9⟩, ⟨0x5e, .jcc .notEqual .short 0x62⟩, ⟨0x60, .clearEbp⟩,
  ⟨0x62, .cmpR10Rsi⟩, ⟨0x65, .jcc .equal .near 0x109⟩,
  ⟨0x6b, .leaMask true⟩, ⟨0x6f, .andEaxR10d⟩, ⟨0x72, .movEbxEdx⟩,
  ⟨0x74, .subEbxEax⟩, ⟨0x76, .movEaxEsi⟩, ⟨0x78, .subEaxR10d⟩,
  ⟨0x7b, .cmpEbxEax⟩, ⟨0x7d, .cmovaEbxEax⟩, ⟨0x80, .cmpEbx 8⟩,
  ⟨0x83, .jcc .below .short 0x104⟩, ⟨0x85, .leaR11⟩,
  -- FILETYPE / legacy decoder
  ⟨0x89, .loadNameLen⟩, ⟨0x8e, .testR8d⟩, ⟨0x91, .jcc .notEqual .short 0xaf⟩,
  ⟨0x93, .cmpType 0⟩, ⟨0x98, .jcc .equal .short 0xaf⟩,
  ⟨0x9a, .cmpInodeZero⟩, ⟨0x9e, .jcc .notEqual .short 0x104⟩,
  ⟨0xa0, .cmpTail 0xde00000c⟩, ⟨0xa8, .jcc .notEqual .short 0x104⟩,
  ⟨0xaa, .cmpEbx 12⟩, ⟨0xad, .jcc .notEqual .short 0x104⟩,
  -- Record geometry
  ⟨0xaf, .loadRecLen⟩, ⟨0xb4, .cmpR12d 8⟩, ⟨0xb8, .jcc .below .short 0x104⟩,
  ⟨0xba, .testR12d 3⟩, ⟨0xc1, .jcc .notEqual .short 0x104⟩,
  ⟨0xc3, .cmpR12dEbx⟩, ⟨0xc6, .jcc .above .short 0x104⟩,
  ⟨0xc8, .leaNameEnd⟩, ⟨0xcb, .cmpEbxR12d⟩, ⟨0xce, .jcc .above .short 0x104⟩,
  -- .name
  ⟨0xd0, .cmpInodeZero⟩, ⟨0xd4, .jcc .equal .short 0xfc⟩,
  ⟨0xd6, .cmpInodeEcx⟩, ⟨0xd9, .jcc .above .short 0x104⟩,
  ⟨0xdb, .cmpType 7⟩, ⟨0xe0, .jcc .above .short 0x104⟩,
  ⟨0xe2, .testEax⟩, ⟨0xe4, .jcc .equal .short 0x104⟩,
  ⟨0xe6, .decEax⟩, ⟨0xe8, .cmpName 0⟩, ⟨0xee, .jcc .equal .short 0x104⟩,
  ⟨0xf0, .cmpName 47⟩, ⟨0xf6, .jcc .equal .short 0x104⟩,
  ⟨0xf8, .testEax⟩, ⟨0xfa, .jcc .notEqual .short 0xe6⟩,
  -- .next, .bad, .done and .invalid
  ⟨0xfc, .addR10dR12d⟩, ⟨0xff, .jmp 0x5b⟩, ⟨0x104, .movEbp 1⟩,
  ⟨0x109, .movEaxEbp⟩, ⟨0x10b, .pop .r12⟩, ⟨0x10d, .pop .rbp⟩,
  ⟨0x10e, .pop .rbx⟩, ⟨0x10f, .ret⟩, ⟨0x110, .movEax 1⟩, ⟨0x115, .ret⟩
]

def image : List Nat := listing.flatMap Line.bytes

def hexDigit (n : Nat) : Char := Char.ofNat (if n < 10 then n + 48 else n + 87)

def renderLine (line : Line) : List Char :=
  (line.bytes.flatMap fun b => [hexDigit (b / 16), hexDigit (b % 16)]) ++ ['\n']

theorem image_size : image.length = 278 := by decide +kernel

theorem certificate_matches :
    String.ofList (listing.flatMap renderLine) = (include_str "Ext4Validator.hex") := by
  decide +kernel

end ProjectAssembly.Ext4.Validator
