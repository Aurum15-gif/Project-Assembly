import ProjectAssembly.PagingCanonical

/-!
# `page_access_is_canonical` (kernel/mm/page_access.asm)

The complete linked function, 19 instructions and 46 bytes. Same contract as
`paging_smp_is_canonical` for RAX, and it preserves RCX and RSP: RCX is
pushed on entry and popped on both return paths.
-/


-- The case-split proofs share one simp set across branches, so some
-- arguments are unused on some branches. Only this style linter is off;
-- every proof is still checked and the axiom audit still applies.
set_option linter.unusedSimpArgs false

namespace ProjectAssembly.PageAccessCanonical

open ProjectAssembly.X86Subset
open ProjectAssembly.BootRangeBytes
open ProjectAssembly.PagingCanonical (spec canonical roundtrip_16 roundtrip_7 sar64_lt run_add run_halted)

def listing : List (List Nat) :=
  [[0x51],                          -- 0x00 push rcx
   [0x83, 0xFE, 0x30],              -- 0x01 cmp esi,48
   [0x74, 0x05],                    -- 0x04 je 0x0b
   [0x83, 0xFE, 0x39],              -- 0x06 cmp esi,57
   [0x75, 0x1F],                    -- 0x09 jne no
   [0xB9, 0x40, 0x00, 0x00, 0x00],  -- 0x0b mov ecx,64
   [0x29, 0xF1],                    -- 0x10 sub ecx,esi
   [0x48, 0x89, 0xF8],              -- 0x12 mov rax,rdi
   [0x48, 0x89, 0xC2],              -- 0x15 mov rdx,rax
   [0x48, 0xD3, 0xE2],              -- 0x18 shl rdx,cl
   [0x48, 0xD3, 0xFA],              -- 0x1b sar rdx,cl
   [0x48, 0x39, 0xC2],              -- 0x1e cmp rdx,rax
   [0x75, 0x07],                    -- 0x21 jne no
   [0xB8, 0x01, 0x00, 0x00, 0x00],  -- 0x23 mov eax,1
   [0x59],                          -- 0x28 pop rcx
   [0xC3],                          -- 0x29 ret
   [0x31, 0xC0],                    -- 0x2a no: xor eax,eax
   [0x59],                          -- 0x2c pop rcx
   [0xC3]]                          -- 0x2d ret

def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "PageAccessCanonical.hex") := by
  decide +kernel

theorem image_length : image.length = 46 := by
  decide +kernel

theorem decode_00 : fetch image 0 = some (.push 1, 1) := by decide +kernel
theorem decode_01 : fetch image 1 = some (.cmpR32Imm8 6 48, 3) := by decide +kernel
theorem decode_04 : fetch image 4 = some (.jcc .z 5, 2) := by decide +kernel
theorem decode_06 : fetch image 6 = some (.cmpR32Imm8 6 57, 3) := by decide +kernel
theorem decode_09 : fetch image 9 = some (.jcc .nz 31, 2) := by decide +kernel
theorem decode_11 : fetch image 11 = some (.movR32Imm 1 64, 5) := by decide +kernel
theorem decode_16 : fetch image 16 = some (.subR32R32 1 6, 2) := by decide +kernel
theorem decode_18 : fetch image 18 = some (.movR64R64 0 7, 3) := by decide +kernel
theorem decode_21 : fetch image 21 = some (.movR64R64 2 0, 3) := by decide +kernel
theorem decode_24 : fetch image 24 = some (.shlR64Cl 2, 3) := by decide +kernel
theorem decode_27 : fetch image 27 = some (.sarR64Cl 2, 3) := by decide +kernel
theorem decode_30 : fetch image 30 = some (.cmpR64R64 2 0, 3) := by decide +kernel
theorem decode_33 : fetch image 33 = some (.jcc .nz 7, 2) := by decide +kernel
theorem decode_35 : fetch image 35 = some (.movR32Imm 0 1, 5) := by decide +kernel
theorem decode_40 : fetch image 40 = some (.pop 1, 1) := by decide +kernel
theorem decode_41 : fetch image 41 = some (.ret, 1) := by decide +kernel
theorem decode_42 : fetch image 42 = some (.xorR32R32 0 0, 2) := by decide +kernel
theorem decode_44 : fetch image 44 = some (.pop 1, 1) := by decide +kernel
theorem decode_45 : fetch image 45 = some (.ret, 1) := by decide +kernel

/-- From offset 0x12 with CL = c and the saved RCX on top of the stack. -/
theorem width_path (n : Nat) (s : State) (x c sp v : Nat)
    (hx : x < 2 ^ 64) (hc : 0 < c) (hc64 : c < 64) (hsp : sp < 2 ^ 64)
    (hpc : s.pc = 18) (hhalt : s.halted = false) (hfault : s.fault = false)
    (h1 : s.reg 1 = c) (h7 : s.reg 7 = x) (h4 : s.reg 4 = sp) (hv : readLE s.mem sp 8 = v) :
    (run image (9 + n) s).halted = true ∧ (run image (9 + n) s).fault = false ∧
      (run image (9 + n) s).reg 0 = (if sar64 (x * 2 ^ c % 2 ^ 64) c = x then 1 else 0) ∧
      (run image (9 + n) s).reg 1 = v ∧
      (run image (9 + n) s).reg 4 = (sp + 8) % W64 := by
  have hxW : x % W64 = x := Nat.mod_eq_of_lt hx
  have hspW : sp % W64 = sp := Nat.mod_eq_of_lt hsp
  have hcm : c % 64 = c := Nat.mod_eq_of_lt hc64
  have hc0 : ¬ c = 0 := by omega
  have hmm : x * 2 ^ c % W64 % W64 = x * 2 ^ c % W64 := Nat.mod_mod _ _
  have hmul : x * 2 ^ c % W64 < 2 ^ 64 := Nat.mod_lt _ (by decide)
  have hsar := sar64_lt (x * 2 ^ c % W64) c hmul hc hc64
  have hsarMod : sar64 (x * 2 ^ c % W64) c % W64 = sar64 (x * 2 ^ c % W64) c :=
    Nat.mod_eq_of_lt hsar
  have hW : W64 = 2 ^ 64 := rfl
  rw [run_add]
  by_cases eq : sar64 (x * 2 ^ c % 2 ^ 64) c = x
  · have eqW : sar64 (x * 2 ^ c % W64) c = x := by rw [hW]; exact eq
    have hh : (run image 9 s).halted = true := by
      simp [run, step, taken, setReg, hpc, hhalt, hfault, h1, h7, h4, hv, decode_18, decode_21,
        decode_24, decode_27, decode_30, decode_33, decode_35, decode_40, decode_41,
        hxW, hspW, hcm, hc0, hmm, hsarMod, eqW]
    rw [run_halted _ _ _ hh]
    simp [run, step, taken, setReg, hpc, hhalt, hfault, h1, h7, h4, hv, decode_18, decode_21,
      decode_24, decode_27, decode_30, decode_33, decode_35, decode_40, decode_41,
      hxW, hspW, hcm, hc0, hmm, hsarMod, eqW, eq]
  · have neW : ¬ sar64 (x * 2 ^ c % W64) c = x := by rw [hW]; exact eq
    have hh : (run image 9 s).halted = true := by
      simp [run, step, taken, setReg, hpc, hhalt, hfault, h1, h7, h4, hv, decode_18, decode_21,
        decode_24, decode_27, decode_30, decode_33, decode_42, decode_44, decode_45,
        hxW, hspW, hcm, hc0, hmm, hsarMod, neW]
    rw [run_halted _ _ _ hh]
    simp [run, step, taken, setReg, hpc, hhalt, hfault, h1, h7, h4, hv, decode_18, decode_21,
      decode_24, decode_27, decode_30, decode_33, decode_42, decode_44, decode_45,
      hxW, hspW, hcm, hc0, hmm, hsarMod, neW, eq]

/-- Every path halts within 16 instructions, returns `PagingCanonical.spec`
in RAX, and restores RCX and RSP. -/
theorem refines_spec (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory)
    (hrdi : reg 7 < 2 ^ 64) (hrcx : reg 1 < 2 ^ 64) (hrsp : reg 4 < 2 ^ 64) :
    (run image 16 (entry reg zf cf mem)).halted = true ∧
      (run image 16 (entry reg zf cf mem)).fault = false ∧
      (run image 16 (entry reg zf cf mem)).reg 0 = spec (reg 7) (reg 6) ∧
      (run image 16 (entry reg zf cf mem)).reg 1 = reg 1 ∧
      (run image 16 (entry reg zf cf mem)).reg 4 = reg 4 := by
  have hW : W64 = 18446744073709551616 := by decide
  have hW32 : W32 = 4294967296 := by decide
  have h7 : reg 7 % W64 = reg 7 := Nat.mod_eq_of_lt hrdi
  have h1 : reg 1 % W64 = reg 1 := Nat.mod_eq_of_lt hrcx
  have h4 : reg 4 % W64 = reg 4 := Nat.mod_eq_of_lt hrsp
  have hb : reg 1 < 18446744073709551616 := hrcx
  -- The saved slot and the restored stack pointer.
  have spLt : (reg 4 + W64 - 8) % W64 < 2 ^ 64 := Nat.mod_lt _ (by decide)
  have restore : ((reg 4 + W64 - 8) % W64 + 8) % W64 = reg 4 := by rw [hW]; omega
  by_cases h48 : reg 6 % W32 = 48
  · have h48p : reg 6 % 2 ^ 32 = 48 := h48
    have h48n : reg 6 % 4294967296 = 48 := h48
    have pre : (run image 5 (entry reg zf cf mem)).pc = 18 ∧
        (run image 5 (entry reg zf cf mem)).halted = false ∧
        (run image 5 (entry reg zf cf mem)).fault = false ∧
        (run image 5 (entry reg zf cf mem)).reg 1 = 16 ∧
        (run image 5 (entry reg zf cf mem)).reg 7 = reg 7 ∧
        (run image 5 (entry reg zf cf mem)).reg 4 = (reg 4 + W64 - 8) % W64 ∧
        readLE (run image 5 (entry reg zf cf mem)).mem ((reg 4 + W64 - 8) % W64) 8 = reg 1 := by
      simp [run, step, entry, taken, setReg, decode_00, decode_01, decode_04, decode_11,
        decode_16, h48, h48n, h1, h4, hW32, hb, read_pushed]
    have post := width_path 2 _ (reg 7) 16 _ (reg 1) hrdi (by decide) (by decide) spLt
      pre.1 pre.2.1 pre.2.2.1 pre.2.2.2.1 pre.2.2.2.2.1 pre.2.2.2.2.2.1 pre.2.2.2.2.2.2
    rw [show (16 : Nat) = 5 + (9 + 2) from rfl, run_add]
    refine ⟨post.1, post.2.1, ?_, post.2.2.2.1, by rw [post.2.2.2.2]; exact restore⟩
    rw [post.2.2.1]
    have rt := roundtrip_16 (reg 7) hrdi
    unfold spec
    by_cases c : canonical 48 (reg 7)
    · simp [rt.mpr c, c, h48p]
    · have nrt : ¬ sar64 (reg 7 * 2 ^ 16 % 2 ^ 64) 16 = reg 7 := fun e => c (rt.mp e)
      simp [nrt, c, h48p]
  · by_cases h57 : reg 6 % W32 = 57
    · have h57p : reg 6 % 2 ^ 32 = 57 := h57
      have h57n : reg 6 % 4294967296 = 57 := h57
      have h48n : ¬ reg 6 % 4294967296 = 48 := h48
      have pre : (run image 7 (entry reg zf cf mem)).pc = 18 ∧
          (run image 7 (entry reg zf cf mem)).halted = false ∧
          (run image 7 (entry reg zf cf mem)).fault = false ∧
          (run image 7 (entry reg zf cf mem)).reg 1 = 7 ∧
          (run image 7 (entry reg zf cf mem)).reg 7 = reg 7 ∧
          (run image 7 (entry reg zf cf mem)).reg 4 = (reg 4 + W64 - 8) % W64 ∧
          readLE (run image 7 (entry reg zf cf mem)).mem ((reg 4 + W64 - 8) % W64) 8 = reg 1 := by
        simp [run, step, entry, taken, setReg, decode_00, decode_01, decode_04, decode_06,
          decode_09, decode_11, decode_16, h48, h57, h57n, h48n, h1, h4, hW32, hb, read_pushed]
      have post := width_path 0 _ (reg 7) 7 _ (reg 1) hrdi (by decide) (by decide) spLt
        pre.1 pre.2.1 pre.2.2.1 pre.2.2.2.1 pre.2.2.2.2.1 pre.2.2.2.2.2.1 pre.2.2.2.2.2.2
      rw [show (16 : Nat) = 7 + (9 + 0) from rfl, run_add]
      refine ⟨post.1, post.2.1, ?_, post.2.2.2.1, by rw [post.2.2.2.2]; exact restore⟩
      rw [post.2.2.1]
      have rt := roundtrip_7 (reg 7) hrdi
      unfold spec
      by_cases c : canonical 57 (reg 7)
      · simp [rt.mpr c, c, h57p]
      · have nrt : ¬ sar64 (reg 7 * 2 ^ 7 % 2 ^ 64) 7 = reg 7 := fun e => c (rt.mp e)
        simp [nrt, c, h57p]
    · have spec0 : spec (reg 7) (reg 6) = 0 := by
        unfold spec
        have a : ¬ reg 6 % 2 ^ 32 = 48 := h48
        have b : ¬ reg 6 % 2 ^ 32 = 57 := h57
        simp [a, b]
      rw [spec0]
      simp [run, step, entry, taken, setReg, decode_00, decode_01, decode_04, decode_06,
        decode_09, decode_42, decode_44, decode_45, h48, h57, h1, h4, restore]

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 46 = image

theorem linked_refines_spec {kernel : List Nat} {offset : Nat} (linked : Linked kernel offset)
    (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory)
    (hrdi : reg 7 < 2 ^ 64) (hrcx : reg 1 < 2 ^ 64) (hrsp : reg 4 < 2 ^ 64) :
    (run ((kernel.drop offset).take 46) 16 (entry reg zf cf mem)).halted = true ∧
      (run ((kernel.drop offset).take 46) 16 (entry reg zf cf mem)).fault = false ∧
      (run ((kernel.drop offset).take 46) 16 (entry reg zf cf mem)).reg 0 =
        spec (reg 7) (reg 6) ∧
      (run ((kernel.drop offset).take 46) 16 (entry reg zf cf mem)).reg 1 = reg 1 ∧
      (run ((kernel.drop offset).take 46) 16 (entry reg zf cf mem)).reg 4 = reg 4 := by
  rw [linked.bytes]
  exact refines_spec reg zf cf mem hrdi hrcx hrsp

end ProjectAssembly.PageAccessCanonical
