import ProjectAssembly.BootRangeBytes
import ProjectAssembly.X86Subset

/-!
# `boot_map_bucket_delta` and `direct_map_install_bucket_delta`

Both helpers assemble to the same 83 bytes (after the M622 fix). RDI/RSI are
an interval's start and end, EDX a shift, RCX the previous interval's last
bucket and R8D whether it is valid. RAX returns the number of new buckets
(or all ones for a misaligned or empty interval) and RDX the interval's last
bucket (zero on error). The proof decodes and executes the certified bytes
with `X86Subset`.
-/


-- The case-split proofs share one simp set across branches, so some
-- arguments are unused on some branches. Only this style linter is off;
-- every proof is still checked and the axiom audit still applies.
set_option linter.unusedSimpArgs false

namespace ProjectAssembly.BucketDelta

open ProjectAssembly.X86Subset

def listing : List (List Nat) :=
  [[0x48, 0xF7, 0xC7, 0xFF, 0x0F, 0x00, 0x00],  -- 0x00 test rdi,0xfff
   [0x75, 0x40],                                -- 0x07 jne bad
   [0x48, 0x39, 0xFE],                          -- 0x09 cmp rsi,rdi
   [0x76, 0x3B],                                -- 0x0c jbe bad
   [0x49, 0x89, 0xCA],                          -- 0x0e mov r10,rcx
   [0x49, 0x89, 0xFB],                          -- 0x11 mov r11,rdi
   [0x49, 0x89, 0xF1],                          -- 0x14 mov r9,rsi
   [0x49, 0xFF, 0xC9],                          -- 0x17 dec r9
   [0x89, 0xD1],                                -- 0x1a mov ecx,edx
   [0x49, 0xD3, 0xEB],                          -- 0x1c shr r11,cl
   [0x49, 0xD3, 0xE9],                          -- 0x1f shr r9,cl
   [0x4C, 0x89, 0xCA],                          -- 0x22 mov rdx,r9
   [0x45, 0x85, 0xC0],                          -- 0x25 test r8d,r8d
   [0x74, 0x0D],                                -- 0x28 je first
   [0x49, 0xFF, 0xC2],                          -- 0x2a inc r10
   [0x74, 0x17],                                -- 0x2d jz zero
   [0x4D, 0x39, 0xD3],                          -- 0x2f cmp r11,r10
   [0x73, 0x03],                                -- 0x32 jae first
   [0x4D, 0x89, 0xD3],                          -- 0x34 mov r11,r10
   [0x4D, 0x39, 0xCB],                          -- 0x37 first: cmp r11,r9
   [0x77, 0x0A],                                -- 0x3a ja zero
   [0x4C, 0x89, 0xC8],                          -- 0x3c mov rax,r9
   [0x4C, 0x29, 0xD8],                          -- 0x3f sub rax,r11
   [0x48, 0xFF, 0xC0],                          -- 0x42 inc rax
   [0xC3],                                      -- 0x45 ret
   [0x31, 0xC0],                                -- 0x46 zero: xor eax,eax
   [0xC3],                                      -- 0x48 ret
   [0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF],  -- 0x49 bad: mov rax,-1
   [0x31, 0xD2],                                -- 0x50 xor edx,edx
   [0xC3]]                                      -- 0x52 ret

def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "BucketDelta.hex") := by
  decide +kernel

theorem image_length : image.length = 83 := by
  decide +kernel

/-- (RAX, RDX) for start s, end e, shift register sh, previous last bucket
prev and previous-valid flag valid. -/
def spec (s e sh prev valid : Nat) : Nat × Nat :=
  if s % 4096 ≠ 0 ∨ e ≤ s then (2 ^ 64 - 1, 0) else
  let c := sh % 2 ^ 32 % 64
  let first := s / 2 ^ c
  let last := (e - 1) / 2 ^ c
  if valid % 2 ^ 32 = 0 then (last + 1 - first, last)
  else if prev = 2 ^ 64 - 1 then (0, last)
  else
    let f := max first (prev + 1)
    (if f ≤ last then last + 1 - f else 0, last)

theorem decode_00 : fetch image 0 = some (.testR64Imm 7 4095, 7) := by decide +kernel
theorem decode_07 : fetch image 7 = some (.jcc .nz 64, 2) := by decide +kernel
theorem decode_09 : fetch image 9 = some (.cmpR64R64 6 7, 3) := by decide +kernel
theorem decode_12 : fetch image 12 = some (.jcc .be 59, 2) := by decide +kernel
theorem decode_14 : fetch image 14 = some (.movR64R64 10 1, 3) := by decide +kernel
theorem decode_17 : fetch image 17 = some (.movR64R64 11 7, 3) := by decide +kernel
theorem decode_20 : fetch image 20 = some (.movR64R64 9 6, 3) := by decide +kernel
theorem decode_23 : fetch image 23 = some (.decR64 9, 3) := by decide +kernel
theorem decode_26 : fetch image 26 = some (.movR32R32 1 2, 2) := by decide +kernel
theorem decode_28 : fetch image 28 = some (.shrR64Cl 11, 3) := by decide +kernel
theorem decode_31 : fetch image 31 = some (.shrR64Cl 9, 3) := by decide +kernel
theorem decode_34 : fetch image 34 = some (.movR64R64 2 9, 3) := by decide +kernel
theorem decode_37 : fetch image 37 = some (.testR32R32 8 8, 3) := by decide +kernel
theorem decode_40 : fetch image 40 = some (.jcc .z 13, 2) := by decide +kernel
theorem decode_42 : fetch image 42 = some (.incR64 10, 3) := by decide +kernel
theorem decode_45 : fetch image 45 = some (.jcc .z 23, 2) := by decide +kernel
theorem decode_47 : fetch image 47 = some (.cmpR64R64 11 10, 3) := by decide +kernel
theorem decode_50 : fetch image 50 = some (.jcc .ae 3, 2) := by decide +kernel
theorem decode_52 : fetch image 52 = some (.movR64R64 11 10, 3) := by decide +kernel
theorem decode_55 : fetch image 55 = some (.cmpR64R64 11 9, 3) := by decide +kernel
theorem decode_58 : fetch image 58 = some (.jcc .a 10, 2) := by decide +kernel
theorem decode_60 : fetch image 60 = some (.movR64R64 0 9, 3) := by decide +kernel
theorem decode_63 : fetch image 63 = some (.subR64R64 0 11, 3) := by decide +kernel
theorem decode_66 : fetch image 66 = some (.incR64 0, 3) := by decide +kernel
theorem decode_69 : fetch image 69 = some (.ret, 1) := by decide +kernel
theorem decode_70 : fetch image 70 = some (.xorR32R32 0 0, 2) := by decide +kernel
theorem decode_72 : fetch image 72 = some (.ret, 1) := by decide +kernel
theorem decode_73 : fetch image 73 = some (.movR64Imm 0 4294967295, 7) := by decide +kernel
theorem decode_80 : fetch image 80 = some (.xorR32R32 2 2, 2) := by decide +kernel
theorem decode_82 : fetch image 82 = some (.ret, 1) := by decide +kernel

theorem low12 (x : Nat) : x &&& 4095 = x % 4096 := by
  have h := Nat.and_two_pow_sub_one_eq_mod x 12
  simpa using h

/-- Every path halts within 26 instructions without leaving the certified
bytes; RAX and RDX equal `spec`. Inputs are 64-bit register values. -/
theorem refines_spec (reg : Nat → Nat) (zf cf : Bool)
    (hs : reg 7 < 2 ^ 64) (he : reg 6 < 2 ^ 64) (hp : reg 1 < 2 ^ 64) :
    (run image 26 (entry reg zf cf)).halted = true ∧
      (run image 26 (entry reg zf cf)).fault = false ∧
      (run image 26 (entry reg zf cf)).reg 0 = (spec (reg 7) (reg 6) (reg 2) (reg 1) (reg 8)).1 ∧
      (run image 26 (entry reg zf cf)).reg 2 = (spec (reg 7) (reg 6) (reg 2) (reg 1) (reg 8)).2 := by
  have hW : W64 = 18446744073709551616 := by decide
  have hW32 : W32 = 4294967296 := by decide
  have hs' : reg 7 % W64 = reg 7 := Nat.mod_eq_of_lt hs
  have he' : reg 6 % W64 = reg 6 := Nat.mod_eq_of_lt he
  have hp' : reg 1 % W64 = reg 1 := Nat.mod_eq_of_lt hp
  have sx : sext32 4095 = 4095 := by decide
  have sxm : sext32 4294967295 = 18446744073709551615 := by decide
  unfold spec
  by_cases mis : reg 7 % 4096 = 0
  · by_cases empty : reg 6 ≤ reg 7
    · by_cases same : reg 6 = reg 7
      · simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_09, decode_12,
          decode_73, decode_80, decode_82, hs', he', sx, sxm, low12, mis, empty, same]
      · have lt : reg 6 < reg 7 := by omega
        simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_09, decode_12,
          decode_73, decode_80, decode_82, hs', he', sx, sxm, low12, mis, empty, same, lt]
    · have notLt : ¬ reg 6 < reg 7 := by omega
      have ne : ¬ reg 6 = reg 7 := by omega
      generalize hc : reg 2 % 4294967296 % 64 = c
      have hcW : reg 2 % W32 % 64 = c := by rw [hW32]; exact hc
      have hcP : reg 2 % 2 ^ 32 % 64 = c := hc
      have decE : (reg 6 + W64 - 1) % W64 = reg 6 - 1 := by rw [hW]; omega
      have fl : reg 7 / 2 ^ c ≤ (reg 6 - 1) / 2 ^ c := Nat.div_le_div_right (by omega)
      have lastLt : (reg 6 - 1) / 2 ^ c < 2 ^ 64 :=
        Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (by omega)
      have firstLt : reg 7 / 2 ^ c < 2 ^ 64 :=
        Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hs
      have lastM : (reg 6 - 1) / 2 ^ c % W64 = (reg 6 - 1) / 2 ^ c := by
        rw [hW]; exact Nat.mod_eq_of_lt (by omega)
      have firstM : reg 7 / 2 ^ c % W64 = reg 7 / 2 ^ c := by
        rw [hW]; exact Nat.mod_eq_of_lt (by omega)
      have subFirst : ((reg 6 - 1) / 2 ^ c + W64 - reg 7 / 2 ^ c) % W64 =
          (reg 6 - 1) / 2 ^ c - reg 7 / 2 ^ c := by rw [hW]; omega
      have incFirst : ((reg 6 - 1) / 2 ^ c - reg 7 / 2 ^ c + 1) % W64 =
          (reg 6 - 1) / 2 ^ c + 1 - reg 7 / 2 ^ c := by rw [hW]; omega
      have notGt : ¬ (reg 6 - 1) / 2 ^ c < reg 7 / 2 ^ c := by omega
      by_cases v0 : reg 8 % 4294967296 = 0
      · have v0' : reg 8 % W32 = 0 := by rw [hW32]; exact v0
        by_cases fe : reg 7 / 2 ^ c = (reg 6 - 1) / 2 ^ c
        · simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_09, decode_12, decode_14, decode_17, decode_20, decode_23, decode_26, decode_28, decode_31, decode_34, decode_37, decode_40, decode_55, decode_58, decode_60, decode_63, decode_66, decode_69,
            hs', he', hp', sx, low12, mis, empty, notLt, ne, hcW, hc, decE, firstM, lastM, v0', v0, eq_true fe, subFirst, incFirst]
        · have flt : reg 7 / 2 ^ c < (reg 6 - 1) / 2 ^ c := by omega
          simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_09, decode_12, decode_14, decode_17, decode_20, decode_23, decode_26, decode_28, decode_31, decode_34, decode_37, decode_40, decode_55, decode_58, decode_60, decode_63, decode_66, decode_69,
            hs', he', hp', sx, low12, mis, empty, notLt, ne, hcW, hc, decE, firstM, lastM, v0', v0, eq_true fe, flt, notGt, subFirst, incFirst]
      · have v0' : ¬ reg 8 % W32 = 0 := by rw [hW32]; exact v0
        by_cases top : reg 1 = 2 ^ 64 - 1
        · have wrap : (reg 1 + 1) % W64 = 0 := by rw [hW, top]; decide
          have topL' : reg 1 = 18446744073709551615 := top
          simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_09, decode_12, decode_14, decode_17, decode_20, decode_23, decode_26, decode_28, decode_31, decode_34, decode_37, decode_40, decode_42, decode_45, decode_70, decode_72,
            hs', he', hp', sx, low12, mis, empty, notLt, ne, hcW, hc, decE, firstM, lastM, v0', v0, wrap, eq_true topL']
        · have topL : ¬ reg 1 = 18446744073709551615 := top
          have noWrap : (reg 1 + 1) % W64 = reg 1 + 1 := by rw [hW]; omega
          have nz : ¬ reg 1 + 1 = 0 := by omega
          have nextMM : (reg 1 + 1) % W64 % W64 = reg 1 + 1 := by rw [noWrap, noWrap]
          by_cases keep : reg 1 + 1 ≤ reg 7 / 2 ^ c
          · have notLt2 : ¬ reg 7 / 2 ^ c < reg 1 + 1 := by omega
            have mx : max (reg 7 / 2 ^ c) (reg 1 + 1) = reg 7 / 2 ^ c := Nat.max_eq_left keep
            have fits : reg 7 / 2 ^ c ≤ (reg 6 - 1) / 2 ^ c := fl
            by_cases fe : reg 7 / 2 ^ c = (reg 6 - 1) / 2 ^ c
            · simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_09, decode_12, decode_14, decode_17, decode_20, decode_23, decode_26, decode_28, decode_31, decode_34, decode_37, decode_40, decode_42, decode_45, decode_47, decode_50, decode_55, decode_58, decode_60, decode_63, decode_66, decode_69,
                hs', he', hp', sx, low12, mis, empty, notLt, ne, hcW, hc, decE, firstM, lastM, v0', v0, top, topL, noWrap, nz, nextMM, notLt2, mx, fits, eq_true fe, subFirst, incFirst]
            · have flt : reg 7 / 2 ^ c < (reg 6 - 1) / 2 ^ c := by omega
              simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_09, decode_12, decode_14, decode_17, decode_20, decode_23, decode_26, decode_28, decode_31, decode_34, decode_37, decode_40, decode_42, decode_45, decode_47, decode_50, decode_55, decode_58, decode_60, decode_63, decode_66, decode_69,
                  hs', he', hp', sx, low12, mis, empty, notLt, ne, hcW, hc, decE, firstM, lastM, v0', v0, top, topL, noWrap, nz, nextMM, notLt2, mx, fits, eq_true fe, flt, notGt, subFirst, incFirst]
          · have lt2 : reg 7 / 2 ^ c < reg 1 + 1 := by omega
            have mx : max (reg 7 / 2 ^ c) (reg 1 + 1) = reg 1 + 1 := Nat.max_eq_right (by omega)
            by_cases fits : reg 1 + 1 ≤ (reg 6 - 1) / 2 ^ c
            · have subP : ((reg 6 - 1) / 2 ^ c + W64 - (reg 1 + 1)) % W64 =
                  (reg 6 - 1) / 2 ^ c - (reg 1 + 1) := by rw [hW]; omega
              have incP : ((reg 6 - 1) / 2 ^ c - (reg 1 + 1) + 1) % W64 =
                  (reg 6 - 1) / 2 ^ c + 1 - (reg 1 + 1) := by rw [hW]; omega
              have notGt2 : ¬ (reg 6 - 1) / 2 ^ c < reg 1 + 1 := by omega
              by_cases fe : reg 1 + 1 = (reg 6 - 1) / 2 ^ c
              · simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_09, decode_12, decode_14, decode_17, decode_20, decode_23, decode_26, decode_28, decode_31, decode_34, decode_37, decode_40, decode_42, decode_45, decode_47, decode_50, decode_52, decode_55, decode_58, decode_60, decode_63, decode_66, decode_69,
                  hs', he', hp', sx, low12, mis, empty, notLt, ne, hcW, hc, decE, firstM, lastM, v0', v0, top, topL, noWrap, nz, nextMM, lt2, mx, fits, eq_true fe, subP, incP, notGt2]
              · have flt : reg 1 + 1 < (reg 6 - 1) / 2 ^ c := by omega
                simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_09, decode_12, decode_14, decode_17, decode_20, decode_23, decode_26, decode_28, decode_31, decode_34, decode_37, decode_40, decode_42, decode_45, decode_47, decode_50, decode_52, decode_55, decode_58, decode_60, decode_63, decode_66, decode_69,
                    hs', he', hp', sx, low12, mis, empty, notLt, ne, hcW, hc, decE, firstM, lastM, v0', v0, top, topL, noWrap, nz, nextMM, lt2, mx, fits, eq_true fe, flt, subP, incP, notGt2]
            · have gt : (reg 6 - 1) / 2 ^ c < reg 1 + 1 := by omega
              have ngt : ¬ reg 1 + 1 < (reg 6 - 1) / 2 ^ c := by omega
              have nfe : ¬ reg 1 + 1 = (reg 6 - 1) / 2 ^ c := by omega
              simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_09, decode_12, decode_14, decode_17, decode_20, decode_23, decode_26, decode_28, decode_31, decode_34, decode_37, decode_40, decode_42, decode_45, decode_47, decode_50, decode_52, decode_55, decode_58, decode_70, decode_72,
                hs', he', hp', sx, low12, mis, empty, notLt, ne, hcW, hc, decE, firstM, lastM, v0', v0, top, topL, noWrap, nz, nextMM, lt2, mx, fits, gt, ngt, nfe]
  · simp [run, step, entry, taken, setReg, decode_00, decode_07, decode_73, decode_80,
      decode_82, hs', sx, sxm, low12, mis]

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 83 = image

theorem linked_refines_spec {kernel : List Nat} {offset : Nat} (linked : Linked kernel offset)
    (reg : Nat → Nat) (zf cf : Bool)
    (hs : reg 7 < 2 ^ 64) (he : reg 6 < 2 ^ 64) (hp : reg 1 < 2 ^ 64) :
    (run ((kernel.drop offset).take 83) 26 (entry reg zf cf)).halted = true ∧
      (run ((kernel.drop offset).take 83) 26 (entry reg zf cf)).fault = false ∧
      (run ((kernel.drop offset).take 83) 26 (entry reg zf cf)).reg 0 =
        (spec (reg 7) (reg 6) (reg 2) (reg 1) (reg 8)).1 ∧
      (run ((kernel.drop offset).take 83) 26 (entry reg zf cf)).reg 2 =
        (spec (reg 7) (reg 6) (reg 2) (reg 1) (reg 8)).2 := by
  rw [linked.bytes]
  exact refines_spec reg zf cf hs he hp

end ProjectAssembly.BucketDelta
