import ProjectAssembly.BootRangeBytes
import ProjectAssembly.X86Subset

/-!
# `acpi_checksum` and `fadt_checksum`

Both firmware parsers link the same 12-byte loop. RDI points at the table
and ECX holds its length; AL accumulates the byte sum modulo 256 and RAX is
returned. The proof executes the certified bytes with `X86Subset`: for any
length 1 ≤ n < 2^32 whose bytes do not wrap the address space, the loop runs
exactly n iterations and returns the byte sum modulo 256.
-/


-- The case-split proofs share one simp set across branches, so some
-- arguments are unused on some branches. Only this style linter is off;
-- every proof is still checked and the axiom audit still applies.
set_option linter.unusedSimpArgs false

namespace ProjectAssembly.Checksum

open ProjectAssembly.X86Subset

def listing : List (List Nat) :=
  [[0x31, 0xC0],        -- 0x00 xor eax,eax
   [0x02, 0x07],        -- 0x02 sum: add al,[rdi]
   [0x48, 0xFF, 0xC7],  -- 0x04 inc rdi
   [0xFF, 0xC9],        -- 0x07 dec ecx
   [0x75, 0xF7],        -- 0x09 jne sum
   [0xC3]]              -- 0x0b ret

def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "Checksum.hex") := by
  decide +kernel

theorem image_length : image.length = 12 := by
  decide +kernel

theorem decode_00 : fetch image 0 = some (.xorR32R32 0 0, 2) := by decide +kernel
theorem decode_02 : fetch image 2 = some (.addR8Mem 0 7, 2) := by decide +kernel
theorem decode_04 : fetch image 4 = some (.incR64 7, 3) := by decide +kernel
theorem decode_07 : fetch image 7 = some (.decR32 1, 2) := by decide +kernel
theorem decode_09 : fetch image 9 = some (.jcc .nz 247, 2) := by decide +kernel
theorem decode_11 : fetch image 11 = some (.ret, 1) := by decide +kernel

/-- Sum of the first k bytes at base. -/
def sumBytes (mem : Nat → Nat) (base : Nat) : Nat → Nat
  | 0 => 0
  | k + 1 => sumBytes mem base k + mem (base + k) % 256

/-- Loop-head invariant at offset 2 after k iterations. -/
def Head (mem : Nat → Nat) (base n k : Nat) (s : State) : Prop :=
  s.pc = 2 ∧ s.halted = false ∧ s.fault = false ∧ s.mem = mem ∧
  s.reg 0 = sumBytes mem base k % 256 ∧ s.reg 7 = base + k ∧ s.reg 1 % W32 = n - k

theorem run_add (m n : Nat) (s : State) :
    run image (m + n) s = run image n (run image m s) := by
  induction m generalizing s with
  | zero => simp [run]
  | succ m ih =>
    rw [show m + 1 + n = (m + n) + 1 by omega]
    simp only [run]
    exact ih (step image s)

/-- One loop iteration (ADD, INC, DEC, JNE). -/
theorem iteration (mem : Nat → Nat) (base n k : Nat) (s : State)
    (head : Head mem base n k s) (hk : k < n) (hn : n < 2 ^ 32) (hb : base + n ≤ 2 ^ 64) :
    (k + 1 < n → Head mem base n (k + 1) (run image 4 s)) ∧
    (k + 1 = n → (run image 4 s).pc = 11 ∧ (run image 4 s).halted = false ∧
      (run image 4 s).fault = false ∧ (run image 4 s).reg 0 = sumBytes mem base n % 256) := by
  unfold Head at head
  obtain ⟨hpc, hh, hf, hm, h0, h7, h1⟩ := head
  have hW : W64 = 18446744073709551616 := by decide
  have hW32 : W32 = 4294967296 := by decide
  have sumLt : sumBytes mem base k % 256 < 256 := Nat.mod_lt _ (by decide)
  have h0W : sumBytes mem base k % 256 % W64 = sumBytes mem base k % 256 := by
    rw [hW]; omega
  have h7W : (base + k) % W64 = base + k := by rw [hW]; omega
  have incW : (base + k + 1) % W64 = base + k + 1 := by rw [hW]; omega
  have decW : (n - k + W32 - 1) % W32 = n - (k + 1) := by rw [hW32]; omega
  have sub0 : sumBytes mem base k % 256 - sumBytes mem base k % 256 = 0 := Nat.sub_self _
  have addStep : (sumBytes mem base k % 256 + mem (base + k) % 256) % 256 =
      sumBytes mem base (k + 1) % 256 := by
    simp [sumBytes]
  have addStep' : (sumBytes mem base k + mem (base + k)) % 256 =
      sumBytes mem base (k + 1) % 256 := by
    simp [sumBytes]
  constructor
  · intro more
    have nz : ¬ n - (k + 1) = 0 := by omega
    have rcx : (n - (k + 1)) % W32 = n - (k + 1) := by rw [hW32]; omega
    unfold Head
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
      simp [run, step, taken, setReg, decode_02, decode_04, decode_07, decode_09, hpc, hh, hf,
        hm, h0, h7, h1, h0W, h7W, incW, decW, sub0, addStep, addStep', nz, rcx]
  · intro last
    have z : n - (k + 1) = 0 := by omega
    have sumN : sumBytes mem base (k + 1) = sumBytes mem base n := by rw [last]
    refine ⟨?_, ?_, ?_, ?_⟩ <;>
      simp [run, step, taken, setReg, decode_02, decode_04, decode_07, decode_09, hpc, hh, hf,
        hm, h0, h7, h1, h0W, h7W, incW, decW, sub0, addStep, addStep', z, ← sumN]

/-- From the loop head after k iterations, 4·(n-k) more instructions reach
the RET with the full sum in RAX. -/
theorem loop (mem : Nat → Nat) (base n : Nat) (hn : n < 2 ^ 32) (hb : base + n ≤ 2 ^ 64) :
    ∀ m k s, m = n - k → k < n → Head mem base n k s →
      (run image (4 * m) s).pc = 11 ∧ (run image (4 * m) s).halted = false ∧
      (run image (4 * m) s).fault = false ∧
      (run image (4 * m) s).reg 0 = sumBytes mem base n % 256 := by
  intro m
  induction m with
  | zero => intro k s hm hk; omega
  | succ m ih =>
    intro k s hm hk head
    have it := iteration mem base n k s head hk hn hb
    rw [show 4 * (m + 1) = 4 + 4 * m by omega, run_add]
    by_cases last : k + 1 = n
    · have m0 : m = 0 := by omega
      subst m0
      simpa [run] using it.2 last
    · exact ih (k + 1) _ (by omega) (by omega) (it.1 (by omega))

/-- The whole function: for 1 ≤ ECX and a non-wrapping table, RAX is the
byte sum modulo 256 after 4·ECX + 2 instructions. -/
theorem refines_spec (reg mem : Nat → Nat) (zf cf : Bool)
    (hn0 : 0 < reg 1 % 2 ^ 32) (hrdi : reg 7 < 2 ^ 64)
    (hb : reg 7 + reg 1 % 2 ^ 32 ≤ 2 ^ 64) :
    (run image (4 * (reg 1 % 2 ^ 32) + 2) (entry reg zf cf (fun _ => 0) mem)).halted = true ∧
      (run image (4 * (reg 1 % 2 ^ 32) + 2) (entry reg zf cf (fun _ => 0) mem)).fault = false ∧
      (run image (4 * (reg 1 % 2 ^ 32) + 2) (entry reg zf cf (fun _ => 0) mem)).reg 0 =
        sumBytes mem (reg 7) (reg 1 % 2 ^ 32) % 256 := by
  have hW : W64 = 18446744073709551616 := by decide
  have hn : reg 1 % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  have h7W : reg 7 % W64 = reg 7 := by rw [hW]; omega
  have head : Head mem (reg 7) (reg 1 % 2 ^ 32) 0 (run image 1 (entry reg zf cf (fun _ => 0) mem)) := by
    unfold Head
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
      simp [run, step, entry, setReg, decode_00, sumBytes, h7W, W32]
  have body := loop mem (reg 7) (reg 1 % 2 ^ 32) hn hb (reg 1 % 2 ^ 32) 0 _ (by omega) hn0 head
  rw [show 4 * (reg 1 % 2 ^ 32) + 2 = 1 + (4 * (reg 1 % 2 ^ 32) + 1) by omega, run_add,
    show 4 * (reg 1 % 2 ^ 32) + 1 = 4 * (reg 1 % 2 ^ 32) + 1 from rfl, run_add]
  obtain ⟨bpc, bh, bf, b0⟩ := body
  refine ⟨?_, ?_, ?_⟩ <;> simp [run, step, decode_11, bpc, bh, bf, b0]

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 12 = image

theorem linked_refines_spec {kernel : List Nat} {offset : Nat} (linked : Linked kernel offset)
    (reg mem : Nat → Nat) (zf cf : Bool)
    (hn0 : 0 < reg 1 % 2 ^ 32) (hrdi : reg 7 < 2 ^ 64)
    (hb : reg 7 + reg 1 % 2 ^ 32 ≤ 2 ^ 64) :
    (run ((kernel.drop offset).take 12) (4 * (reg 1 % 2 ^ 32) + 2)
        (entry reg zf cf (fun _ => 0) mem)).reg 0 =
      sumBytes mem (reg 7) (reg 1 % 2 ^ 32) % 256 := by
  rw [linked.bytes]
  exact (refines_spec reg mem zf cf hn0 hrdi hb).2.2

end ProjectAssembly.Checksum
