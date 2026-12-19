import ProjectAssembly.BootRangeBytes
import ProjectAssembly.X86Subset

/-!
# `paging_space_ranges_disjoint` (kernel/mm/paging_space.asm)

The complete linked function, 18 instructions and 45 bytes. RDI/RSI are the
start and length of range A, RDX/RCX of range B. EAX is 1 exactly when both
half-open ranges are nonempty, neither end wraps past 2^64, and the ranges
do not intersect. The proof decodes and executes the certified bytes with
`X86Subset`.
-/


-- The case-split proofs share one simp set across branches, so some
-- arguments are unused on some branches. Only this style linter is off;
-- every proof is still checked and the axiom audit still applies.
set_option linter.unusedSimpArgs false

namespace ProjectAssembly.RangesDisjoint

open ProjectAssembly.X86Subset

def listing : List (List Nat) :=
  [[0x48, 0x85, 0xF6],              -- 0x00 test rsi,rsi
   [0x74, 0x1F],                    -- 0x03 je no
   [0x48, 0x85, 0xC9],              -- 0x05 test rcx,rcx
   [0x74, 0x1A],                    -- 0x08 je no
   [0x48, 0x89, 0xF8],              -- 0x0a mov rax,rdi
   [0x48, 0x01, 0xF0],              -- 0x0d add rax,rsi
   [0x72, 0x12],                    -- 0x10 jb no
   [0x49, 0x89, 0xD0],              -- 0x12 mov r8,rdx
   [0x49, 0x01, 0xC8],              -- 0x15 add r8,rcx
   [0x72, 0x0A],                    -- 0x18 jb no
   [0x4C, 0x39, 0xC7],              -- 0x1a cmp rdi,r8
   [0x73, 0x08],                    -- 0x1d jae yes
   [0x48, 0x39, 0xC2],              -- 0x1f cmp rdx,rax
   [0x73, 0x03],                    -- 0x22 jae yes
   [0x31, 0xC0],                    -- 0x24 no: xor eax,eax
   [0xC3],                          -- 0x26 ret
   [0xB8, 0x01, 0x00, 0x00, 0x00],  -- 0x27 yes: mov eax,1
   [0xC3]]                          -- 0x2c ret

def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "RangesDisjoint.hex") := by
  decide +kernel

theorem image_length : image.length = 45 := by
  decide +kernel

/-- Range A = [a, a+n), range B = [b, b+m). -/
def spec (a n b m : Nat) : Nat :=
  if n = 0 ∨ m = 0 then 0
  else if 2 ^ 64 ≤ a + n ∨ 2 ^ 64 ≤ b + m then 0
  else if b + m ≤ a ∨ a + n ≤ b then 1 else 0

theorem decode_00 : fetch image 0 = some (.testR64R64 6 6, 3) := by decide +kernel
theorem decode_03 : fetch image 3 = some (.jcc .z 31, 2) := by decide +kernel
theorem decode_05 : fetch image 5 = some (.testR64R64 1 1, 3) := by decide +kernel
theorem decode_08 : fetch image 8 = some (.jcc .z 26, 2) := by decide +kernel
theorem decode_10 : fetch image 10 = some (.movR64R64 0 7, 3) := by decide +kernel
theorem decode_13 : fetch image 13 = some (.addR64R64 0 6, 3) := by decide +kernel
theorem decode_16 : fetch image 16 = some (.jcc .b 18, 2) := by decide +kernel
theorem decode_18 : fetch image 18 = some (.movR64R64 8 2, 3) := by decide +kernel
theorem decode_21 : fetch image 21 = some (.addR64R64 8 1, 3) := by decide +kernel
theorem decode_24 : fetch image 24 = some (.jcc .b 10, 2) := by decide +kernel
theorem decode_26 : fetch image 26 = some (.cmpR64R64 7 8, 3) := by decide +kernel
theorem decode_29 : fetch image 29 = some (.jcc .ae 8, 2) := by decide +kernel
theorem decode_31 : fetch image 31 = some (.cmpR64R64 2 0, 3) := by decide +kernel
theorem decode_34 : fetch image 34 = some (.jcc .ae 3, 2) := by decide +kernel
theorem decode_36 : fetch image 36 = some (.xorR32R32 0 0, 2) := by decide +kernel
theorem decode_38 : fetch image 38 = some (.ret, 1) := by decide +kernel
theorem decode_39 : fetch image 39 = some (.movR32Imm 0 1, 5) := by decide +kernel
theorem decode_44 : fetch image 44 = some (.ret, 1) := by decide +kernel

/-- Every path halts within 16 instructions without leaving the certified
bytes and returns `spec` in RAX. Inputs are 64-bit register values. -/
theorem refines_spec (reg : Nat → Nat) (zf cf : Bool)
    (ha : reg 7 < 2 ^ 64) (hn : reg 6 < 2 ^ 64) (hb : reg 2 < 2 ^ 64) (hm : reg 1 < 2 ^ 64) :
    (run image 16 (entry reg zf cf)).halted = true ∧
      (run image 16 (entry reg zf cf)).fault = false ∧
      (run image 16 (entry reg zf cf)).reg 0 = spec (reg 7) (reg 6) (reg 2) (reg 1) := by
  have hW : W64 = 2 ^ 64 := rfl
  have ha' : reg 7 % W64 = reg 7 := Nat.mod_eq_of_lt ha
  have hn' : reg 6 % W64 = reg 6 := Nat.mod_eq_of_lt hn
  have hb' : reg 2 % W64 = reg 2 := Nat.mod_eq_of_lt hb
  have hm' : reg 1 % W64 = reg 1 := Nat.mod_eq_of_lt hm
  unfold spec
  by_cases n0 : reg 6 = 0
  · simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_36, decode_38,
      hn', n0]
  · by_cases m0 : reg 1 = 0
    · simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_05, decode_08,
        decode_36, decode_38, hn', hm', n0, m0]
    · by_cases ovA : 2 ^ 64 ≤ reg 7 + reg 6
      · have ovA' : W64 ≤ reg 7 + reg 6 := by rw [hW]; exact ovA
        simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_05, decode_08,
          decode_10, decode_13, decode_16, decode_36, decode_38,
          ha', hn', hm', n0, m0, ovA, ovA']
      · have ovA' : ¬ W64 ≤ reg 7 + reg 6 := by rw [hW]; exact ovA
        have sumA : (reg 7 + reg 6) % W64 = reg 7 + reg 6 := Nat.mod_eq_of_lt (by rw [hW]; omega)
        by_cases ovB : 2 ^ 64 ≤ reg 2 + reg 1
        · have ovB' : W64 ≤ reg 2 + reg 1 := by rw [hW]; exact ovB
          simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_05, decode_08,
            decode_10, decode_13, decode_16, decode_18, decode_21, decode_24,
            decode_36, decode_38, ha', hn', hb', hm', n0, m0, ovA, ovA', sumA, ovB, ovB']
        · have ovB' : ¬ W64 ≤ reg 2 + reg 1 := by rw [hW]; exact ovB
          have sumB : (reg 2 + reg 1) % W64 = reg 2 + reg 1 :=
            Nat.mod_eq_of_lt (by rw [hW]; omega)
          by_cases afterB : reg 2 + reg 1 ≤ reg 7
          · have notLt : ¬ reg 7 < reg 2 + reg 1 := by omega
            simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_05, decode_08,
              decode_10, decode_13, decode_16, decode_18, decode_21, decode_24, decode_26,
              decode_29, decode_39, decode_44, ha', hn', hb', hm', n0, m0, ovA, ovA', sumA,
              ovB, ovB', sumB, afterB, notLt]
          · have lt : reg 7 < reg 2 + reg 1 := by omega
            by_cases afterA : reg 7 + reg 6 ≤ reg 2
            · have notLt2 : ¬ reg 2 < reg 7 + reg 6 := by omega
              simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_05,
                decode_08, decode_10, decode_13, decode_16, decode_18, decode_21, decode_24,
                decode_26, decode_29, decode_31, decode_34, decode_39, decode_44,
                ha', hn', hb', hm', n0, m0, ovA, ovA', sumA, ovB, ovB', sumB, afterB, lt,
                afterA, notLt2]
            · have lt2 : reg 2 < reg 7 + reg 6 := by omega
              simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_05,
                decode_08, decode_10, decode_13, decode_16, decode_18, decode_21, decode_24,
                decode_26, decode_29, decode_31, decode_34, decode_36, decode_38,
                ha', hn', hb', hm', n0, m0, ovA, ovA', sumA, ovB, ovB', sumB, afterB, lt,
                afterA, lt2]

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 45 = image

theorem linked_refines_spec {kernel : List Nat} {offset : Nat} (linked : Linked kernel offset)
    (reg : Nat → Nat) (zf cf : Bool)
    (ha : reg 7 < 2 ^ 64) (hn : reg 6 < 2 ^ 64) (hb : reg 2 < 2 ^ 64) (hm : reg 1 < 2 ^ 64) :
    (run ((kernel.drop offset).take 45) 16 (entry reg zf cf)).halted = true ∧
      (run ((kernel.drop offset).take 45) 16 (entry reg zf cf)).fault = false ∧
      (run ((kernel.drop offset).take 45) 16 (entry reg zf cf)).reg 0 =
        spec (reg 7) (reg 6) (reg 2) (reg 1) := by
  rw [linked.bytes]
  exact refines_spec reg zf cf ha hn hb hm

end ProjectAssembly.RangesDisjoint
