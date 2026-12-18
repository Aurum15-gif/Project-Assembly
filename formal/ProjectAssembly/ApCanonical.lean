import ProjectAssembly.PagingCanonical

/-!
# `ap_trampoline_validate_canonical` (kernel/cpu/ap_trampoline_validate.asm)

The complete linked function, 18 instructions and 50 bytes. Same contract
as `paging_smp_is_canonical`: EAX is 1 exactly when ESI is 48 or 57 and RDI
is canonical for that width. The specification and the SHL/SAR round-trip
lemmas are shared with `PagingCanonical`.
-/


-- The case-split proofs share one simp set across branches, so some
-- arguments are unused on some branches. Only this style linter is off;
-- every proof is still checked and the axiom audit still applies.
set_option linter.unusedSimpArgs false

namespace ProjectAssembly.ApCanonical

open ProjectAssembly.X86Subset
open ProjectAssembly.PagingCanonical (spec canonical roundtrip_16 roundtrip_7 sar64_lt run_add run_halted)

def listing : List (List Nat) :=
  [[0x89, 0xF1],                    -- 0x00 mov ecx,esi
   [0x83, 0xF9, 0x30],              -- 0x02 cmp ecx,48
   [0x74, 0x0C],                    -- 0x05 je 0x13
   [0x83, 0xF9, 0x39],              -- 0x07 cmp ecx,57
   [0x75, 0x23],                    -- 0x0a jne bad
   [0xB9, 0x07, 0x00, 0x00, 0x00],  -- 0x0c mov ecx,7
   [0xEB, 0x05],                    -- 0x11 jmp 0x18
   [0xB9, 0x10, 0x00, 0x00, 0x00],  -- 0x13 mov ecx,16
   [0x48, 0x89, 0xF8],              -- 0x18 mov rax,rdi
   [0x48, 0x89, 0xC2],              -- 0x1b mov rdx,rax
   [0x48, 0xD3, 0xE2],              -- 0x1e shl rdx,cl
   [0x48, 0xD3, 0xFA],              -- 0x21 sar rdx,cl
   [0x48, 0x39, 0xC2],              -- 0x24 cmp rdx,rax
   [0x75, 0x06],                    -- 0x27 jne bad
   [0xB8, 0x01, 0x00, 0x00, 0x00],  -- 0x29 mov eax,1
   [0xC3],                          -- 0x2e ret
   [0x31, 0xC0],                    -- 0x2f bad: xor eax,eax
   [0xC3]]                          -- 0x31 ret

def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ApCanonical.hex") := by
  decide +kernel

theorem image_length : image.length = 50 := by
  decide +kernel

theorem decode_00 : fetch image 0 = some (.movR32R32 1 6, 2) := by decide +kernel
theorem decode_02 : fetch image 2 = some (.cmpR32Imm8 1 48, 3) := by decide +kernel
theorem decode_05 : fetch image 5 = some (.jcc .z 12, 2) := by decide +kernel
theorem decode_07 : fetch image 7 = some (.cmpR32Imm8 1 57, 3) := by decide +kernel
theorem decode_10 : fetch image 10 = some (.jcc .nz 35, 2) := by decide +kernel
theorem decode_12 : fetch image 12 = some (.movR32Imm 1 7, 5) := by decide +kernel
theorem decode_17 : fetch image 17 = some (.jcc .always 5, 2) := by decide +kernel
theorem decode_19 : fetch image 19 = some (.movR32Imm 1 16, 5) := by decide +kernel
theorem decode_24 : fetch image 24 = some (.movR64R64 0 7, 3) := by decide +kernel
theorem decode_27 : fetch image 27 = some (.movR64R64 2 0, 3) := by decide +kernel
theorem decode_30 : fetch image 30 = some (.shlR64Cl 2, 3) := by decide +kernel
theorem decode_33 : fetch image 33 = some (.sarR64Cl 2, 3) := by decide +kernel
theorem decode_36 : fetch image 36 = some (.cmpR64R64 2 0, 3) := by decide +kernel
theorem decode_39 : fetch image 39 = some (.jcc .nz 6, 2) := by decide +kernel
theorem decode_41 : fetch image 41 = some (.movR32Imm 0 1, 5) := by decide +kernel
theorem decode_46 : fetch image 46 = some (.ret, 1) := by decide +kernel
theorem decode_47 : fetch image 47 = some (.xorR32R32 0 0, 2) := by decide +kernel
theorem decode_49 : fetch image 49 = some (.ret, 1) := by decide +kernel

/-- From offset 0x18 with CL = c, the remaining eight instructions return the
round-trip comparison of RDI. -/
theorem width_path (n : Nat) (s : State) (x c : Nat)
    (hx : x < 2 ^ 64) (hc : 0 < c) (hc64 : c < 64)
    (hpc : s.pc = 24) (hhalt : s.halted = false) (hfault : s.fault = false) (h1 : s.reg 1 = c) (h7 : s.reg 7 = x) :
    (run image (8 + n) s).halted = true ∧ (run image (8 + n) s).fault = false ∧
      (run image (8 + n) s).reg 0 = if sar64 (x * 2 ^ c % 2 ^ 64) c = x then 1 else 0 := by
  have hxW : x % W64 = x := Nat.mod_eq_of_lt hx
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
    have hh : (run image 8 s).halted = true := by
      simp [run, step, taken, setReg, hpc, hhalt, hfault, h1, h7, decode_24, decode_27, decode_30,
        decode_33, decode_36, decode_39, decode_41, decode_46, hxW, hcm, hc0, hmm, hsarMod, eqW]
    rw [run_halted _ _ _ hh]
    simp [run, step, taken, setReg, hpc, hhalt, hfault, h1, h7, decode_24, decode_27, decode_30,
      decode_33, decode_36, decode_39, decode_41, decode_46, hxW, hcm, hc0, hmm, hsarMod, eqW, eq]
  · have neW : ¬ sar64 (x * 2 ^ c % W64) c = x := by rw [hW]; exact eq
    have hh : (run image 8 s).halted = true := by
      simp [run, step, taken, setReg, hpc, hhalt, hfault, h1, h7, decode_24, decode_27, decode_30,
        decode_33, decode_36, decode_39, decode_47, decode_49, hxW, hcm, hc0, hmm, hsarMod, neW]
    rw [run_halted _ _ _ hh]
    simp [run, step, taken, setReg, hpc, hhalt, hfault, h1, h7, decode_24, decode_27, decode_30,
      decode_33, decode_36, decode_39, decode_47, decode_49, hxW, hcm, hc0, hmm, hsarMod, neW, eq]

/-- Every path halts within 15 instructions without leaving the certified
bytes and returns `PagingCanonical.spec` in RAX. -/
theorem refines_spec (reg : Nat → Nat) (zf cf : Bool) (hrdi : reg 7 < 2 ^ 64) :
    (run image 15 (entry reg zf cf)).halted = true ∧
      (run image 15 (entry reg zf cf)).fault = false ∧
      (run image 15 (entry reg zf cf)).reg 0 = spec (reg 7) (reg 6) := by
  have hW32 : W32 = 4294967296 := rfl
  have h6m : reg 6 % W32 % W32 = reg 6 % W32 := Nat.mod_mod _ _
  by_cases h48 : reg 6 % W32 = 48
  · have h48p : reg 6 % 2 ^ 32 = 48 := h48
    have pre : (run image 4 (entry reg zf cf)).pc = 24 ∧
        (run image 4 (entry reg zf cf)).halted = false ∧
        (run image 4 (entry reg zf cf)).fault = false ∧
        (run image 4 (entry reg zf cf)).reg 1 = 16 ∧
        (run image 4 (entry reg zf cf)).reg 7 = reg 7 := by
      simp [run, step, entry, taken, setReg, decode_00, decode_02, decode_05, decode_19,
        h6m, h48]
    have post := width_path 3 _ (reg 7) 16 hrdi (by decide) (by decide)
      pre.1 pre.2.1 pre.2.2.1 pre.2.2.2.1 pre.2.2.2.2
    rw [show (15 : Nat) = 4 + (8 + 3) from rfl, run_add]
    refine ⟨post.1, post.2.1, ?_⟩
    rw [post.2.2]
    have rt := roundtrip_16 (reg 7) hrdi
    unfold spec
    by_cases c : canonical 48 (reg 7)
    · simp [rt.mpr c, c, h48p]
    · have nrt : ¬ sar64 (reg 7 * 2 ^ 16 % 2 ^ 64) 16 = reg 7 := fun e => c (rt.mp e)
      simp [nrt, c, h48p]
  · by_cases h57 : reg 6 % W32 = 57
    · have h57p : reg 6 % 2 ^ 32 = 57 := h57
      have pre : (run image 7 (entry reg zf cf)).pc = 24 ∧
          (run image 7 (entry reg zf cf)).halted = false ∧
          (run image 7 (entry reg zf cf)).fault = false ∧
          (run image 7 (entry reg zf cf)).reg 1 = 7 ∧
          (run image 7 (entry reg zf cf)).reg 7 = reg 7 := by
        simp [run, step, entry, taken, setReg, decode_00, decode_02, decode_05, decode_07,
          decode_10, decode_12, decode_17, h6m, h48, h57]
      have post := width_path 0 _ (reg 7) 7 hrdi (by decide) (by decide)
        pre.1 pre.2.1 pre.2.2.1 pre.2.2.2.1 pre.2.2.2.2
      rw [show (15 : Nat) = 7 + (8 + 0) from rfl, run_add]
      refine ⟨post.1, post.2.1, ?_⟩
      rw [post.2.2]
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
      simp [run, step, entry, taken, setReg, decode_00, decode_02, decode_05, decode_07,
        decode_10, decode_47, decode_49, h6m, h48, h57]

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 50 = image

theorem linked_refines_spec {kernel : List Nat} {offset : Nat} (linked : Linked kernel offset)
    (reg : Nat → Nat) (zf cf : Bool) (hrdi : reg 7 < 2 ^ 64) :
    (run ((kernel.drop offset).take 50) 15 (entry reg zf cf)).halted = true ∧
      (run ((kernel.drop offset).take 50) 15 (entry reg zf cf)).fault = false ∧
      (run ((kernel.drop offset).take 50) 15 (entry reg zf cf)).reg 0 =
        spec (reg 7) (reg 6) := by
  rw [linked.bytes]
  exact refines_spec reg zf cf hrdi

end ProjectAssembly.ApCanonical
