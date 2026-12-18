import ProjectAssembly.BootRangeBytes
import ProjectAssembly.X86Subset

/-!
# `paging_smp_is_canonical` (kernel/mm/paging_smp.asm)

The complete linked function, 15 instructions and 40 bytes. RDI is a virtual
address and ESI a virtual-address width; EAX is 1 exactly when the width is
48 or 57 and the address is canonical for it (bits 63..w-1 all equal).
The proof decodes and executes the certified bytes with `X86Subset`.
-/


-- The case-split proofs share one simp set across branches, so some
-- arguments are unused on some branches. Only this style linter is off;
-- every proof is still checked and the axiom audit still applies.
set_option linter.unusedSimpArgs false

namespace ProjectAssembly.PagingCanonical

open ProjectAssembly.X86Subset

def listing : List (List Nat) :=
  [[0x83, 0xFE, 0x30],              -- 0x00 cmp esi,48
   [0x74, 0x05],                    -- 0x03 je 0x0a
   [0x83, 0xFE, 0x39],              -- 0x05 cmp esi,57
   [0x75, 0x1B],                    -- 0x08 jne 0x25
   [0x48, 0x89, 0xF8],              -- 0x0a mov rax,rdi
   [0xB9, 0x40, 0x00, 0x00, 0x00],  -- 0x0d mov ecx,64
   [0x29, 0xF1],                    -- 0x12 sub ecx,esi
   [0x48, 0xD3, 0xE0],              -- 0x14 shl rax,cl
   [0x48, 0xD3, 0xF8],              -- 0x17 sar rax,cl
   [0x48, 0x39, 0xF8],              -- 0x1a cmp rax,rdi
   [0x75, 0x06],                    -- 0x1d jne 0x25
   [0xB8, 0x01, 0x00, 0x00, 0x00],  -- 0x1f mov eax,1
   [0xC3],                          -- 0x24 ret
   [0x31, 0xC0],                    -- 0x25 xor eax,eax
   [0xC3]]                          -- 0x27 ret

def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "PagingCanonical.hex") := by
  decide +kernel

theorem image_length : image.length = 40 := by
  decide +kernel

/-- Canonical for width w: the address lies in the low or high half of the
w-bit sign-extended space. -/
def canonical (w x : Nat) : Prop := x < 2 ^ (w - 1) ∨ 2 ^ 64 - 2 ^ (w - 1) ≤ x

instance (w x : Nat) : Decidable (canonical w x) := by
  unfold canonical; infer_instance

def spec (rdi esi : Nat) : Nat :=
  let w := esi % 2 ^ 32
  if (w = 48 ∨ w = 57) ∧ canonical w rdi then 1 else 0

theorem decode_00 : fetch image 0 = some (.cmpR32Imm8 6 48, 3) := by decide +kernel
theorem decode_03 : fetch image 3 = some (.jcc .z 5, 2) := by decide +kernel
theorem decode_05 : fetch image 5 = some (.cmpR32Imm8 6 57, 3) := by decide +kernel
theorem decode_08 : fetch image 8 = some (.jcc .nz 27, 2) := by decide +kernel
theorem decode_10 : fetch image 10 = some (.movR64R64 0 7, 3) := by decide +kernel
theorem decode_13 : fetch image 13 = some (.movR32Imm 1 64, 5) := by decide +kernel
theorem decode_18 : fetch image 18 = some (.subR32R32 1 6, 2) := by decide +kernel
theorem decode_20 : fetch image 20 = some (.shlR64Cl 0, 3) := by decide +kernel
theorem decode_23 : fetch image 23 = some (.sarR64Cl 0, 3) := by decide +kernel
theorem decode_26 : fetch image 26 = some (.cmpR64R64 0 7, 3) := by decide +kernel
theorem decode_29 : fetch image 29 = some (.jcc .nz 6, 2) := by decide +kernel
theorem decode_31 : fetch image 31 = some (.movR32Imm 0 1, 5) := by decide +kernel
theorem decode_36 : fetch image 36 = some (.ret, 1) := by decide +kernel
theorem decode_37 : fetch image 37 = some (.xorR32R32 0 0, 2) := by decide +kernel
theorem decode_39 : fetch image 39 = some (.ret, 1) := by decide +kernel

/-! ## The shift round trip is exactly canonicality -/

theorem roundtrip_16 (x : Nat) (hx : x < 2 ^ 64) :
    sar64 (x * 2 ^ 16 % 2 ^ 64) 16 = x ↔ canonical 48 x := by
  unfold sar64 canonical
  simp only [Nat.reducePow, Nat.reduceSub] at *
  split <;> omega

theorem roundtrip_7 (x : Nat) (hx : x < 2 ^ 64) :
    sar64 (x * 2 ^ 7 % 2 ^ 64) 7 = x ↔ canonical 57 x := by
  unfold sar64 canonical
  simp only [Nat.reducePow, Nat.reduceSub] at *
  split <;> omega

theorem sar64_lt (v c : Nat) (hv : v < 2 ^ 64) (hc : 0 < c) (hc64 : c < 64) :
    sar64 v c < 2 ^ 64 := by
  unfold sar64
  have hpos : 0 < 2 ^ c := Nat.two_pow_pos c
  have hdiv : v / 2 ^ c ≤ v := Nat.div_le_self v (2 ^ c)
  split
  · omega
  · have hq : v / 2 ^ c < 2 ^ (64 - c) := by
      apply Nat.div_lt_of_lt_mul
      rw [← Nat.pow_add, Nat.add_sub_of_le (by omega : c ≤ 64)]
      exact hv
    have hle : 2 ^ (64 - c) ≤ 2 ^ 64 := Nat.pow_le_pow_right (by decide) (by omega)
    omega

/-! ## The whole function -/

theorem run_halted (code : List Nat) (n : Nat) (s : State) (h : s.halted = true) :
    run code n s = s := by
  induction n with
  | zero => rfl
  | succ n ih => simp [run, step, h, ih]

theorem run_add (code : List Nat) (m n : Nat) (s : State) :
    run code (m + n) s = run code n (run code m s) := by
  induction m generalizing s with
  | zero => simp [run]
  | succ m ih =>
    rw [show m + 1 + n = (m + n) + 1 by omega]
    simp only [run]
    exact ih (step code s)

/-- From offset 0x14 with RAX = RDI = x and CL = c, the remaining six
instructions return the round-trip comparison. -/
theorem width_path (n : Nat) (s : State) (x c : Nat)
    (hx : x < 2 ^ 64) (hc : 0 < c) (hc64 : c < 64)
    (hpc : s.pc = 20) (hhalt : s.halted = false) (hfault : s.fault = false)
    (h0 : s.reg 0 = x) (h1 : s.reg 1 = c) (h7 : s.reg 7 = x) :
    (run image (6 + n) s).halted = true ∧ (run image (6 + n) s).fault = false ∧
      (run image (6 + n) s).reg 0 = if sar64 (x * 2 ^ c % 2 ^ 64) c = x then 1 else 0 := by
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
    have hh : (run image 6 s).halted = true := by
      simp [run, step, taken, setReg, hpc, hhalt, hfault, h0, h1, h7, decode_20, decode_23,
        decode_26, decode_29, decode_31, decode_36, hxW, hcm, hc0, hmm, eqW]
    rw [run_halted _ _ _ hh]
    simp [run, step, taken, setReg, hpc, hhalt, hfault, h0, h1, h7, decode_20, decode_23,
      decode_26, decode_29, decode_31, decode_36, hxW, hcm, hc0, hmm, eqW, eq]
  · have neW : ¬ sar64 (x * 2 ^ c % W64) c = x := by rw [hW]; exact eq
    have hh : (run image 6 s).halted = true := by
      simp [run, step, taken, setReg, hpc, hhalt, hfault, h0, h1, h7, decode_20, decode_23,
        decode_26, decode_29, decode_37, decode_39, hxW, hcm, hc0, hmm, hsarMod, neW]
    rw [run_halted _ _ _ hh]
    simp [run, step, taken, setReg, hpc, hhalt, hfault, h0, h1, h7, decode_20, decode_23,
      decode_26, decode_29, decode_37, decode_39, hxW, hcm, hc0, hmm, hsarMod, neW, eq]

/-- Every path halts within 13 instructions without leaving the certified
bytes and returns `spec` in RAX. -/
theorem refines_spec (reg : Nat → Nat) (zf cf : Bool) (hrdi : reg 7 < 2 ^ 64) :
    (run image 13 (entry reg zf cf)).halted = true ∧
      (run image 13 (entry reg zf cf)).fault = false ∧
      (run image 13 (entry reg zf cf)).reg 0 = spec (reg 7) (reg 6) := by
  have h7 : reg 7 % W64 = reg 7 := Nat.mod_eq_of_lt hrdi
  have hW32 : W32 = 4294967296 := rfl
  by_cases h48 : reg 6 % W32 = 48
  · have h48n : reg 6 % 4294967296 = 48 := h48
    have h48p : reg 6 % 2 ^ 32 = 48 := h48
    have pc5 : (run image 5 (entry reg zf cf)).pc = 20 ∧
        (run image 5 (entry reg zf cf)).halted = false ∧
        (run image 5 (entry reg zf cf)).fault = false ∧
        (run image 5 (entry reg zf cf)).reg 0 = reg 7 ∧
        (run image 5 (entry reg zf cf)).reg 1 = 16 ∧
        (run image 5 (entry reg zf cf)).reg 7 = reg 7 := by
      simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_10, decode_13,
        decode_18, h48n, h7, hW32]
    have post := width_path 2 _ (reg 7) 16 hrdi (by decide) (by decide)
      pc5.1 pc5.2.1 pc5.2.2.1 pc5.2.2.2.1 pc5.2.2.2.2.1 pc5.2.2.2.2.2
    rw [show (13 : Nat) = 5 + (6 + 2) from rfl, run_add]
    refine ⟨post.1, post.2.1, ?_⟩
    rw [post.2.2]
    have rt := roundtrip_16 (reg 7) hrdi
    unfold spec
    by_cases c : canonical 48 (reg 7)
    · simp [rt.mpr c, c, h48p]
    · have nrt : ¬ sar64 (reg 7 * 2 ^ 16 % 2 ^ 64) 16 = reg 7 := fun e => c (rt.mp e)
      simp [nrt, c, h48p]
  · by_cases h57 : reg 6 % W32 = 57
    · have h57n : reg 6 % 4294967296 = 57 := h57
      have h57p : reg 6 % 2 ^ 32 = 57 := h57
      have h48n : ¬ reg 6 % 4294967296 = 48 := h48
      have pc6 : (run image 7 (entry reg zf cf)).pc = 20 ∧
          (run image 7 (entry reg zf cf)).halted = false ∧
          (run image 7 (entry reg zf cf)).fault = false ∧
          (run image 7 (entry reg zf cf)).reg 0 = reg 7 ∧
          (run image 7 (entry reg zf cf)).reg 1 = 7 ∧
          (run image 7 (entry reg zf cf)).reg 7 = reg 7 := by
        simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_05, decode_08,
          decode_10, decode_13, decode_18, h57n, h48n, h7, hW32]
      have post := width_path 0 _ (reg 7) 7 hrdi (by decide) (by decide)
        pc6.1 pc6.2.1 pc6.2.2.1 pc6.2.2.2.1 pc6.2.2.2.2.1 pc6.2.2.2.2.2
      rw [show (13 : Nat) = 7 + (6 + 0) from rfl, run_add]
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
      simp [run, step, entry, taken, setReg, decode_00, decode_03, decode_05, decode_08,
        decode_37, decode_39, h48, h57]

/-! ## Binding to the linked kernel -/

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 40 = image

theorem linked_refines_spec {kernel : List Nat} {offset : Nat} (linked : Linked kernel offset)
    (reg : Nat → Nat) (zf cf : Bool) (hrdi : reg 7 < 2 ^ 64) :
    (run ((kernel.drop offset).take 40) 13 (entry reg zf cf)).halted = true ∧
      (run ((kernel.drop offset).take 40) 13 (entry reg zf cf)).fault = false ∧
      (run ((kernel.drop offset).take 40) 13 (entry reg zf cf)).reg 0 =
        spec (reg 7) (reg 6) := by
  rw [linked.bytes]
  exact refines_spec reg zf cf hrdi

end ProjectAssembly.PagingCanonical
