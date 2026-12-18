import ProjectAssembly.BootRangeBytes
import ProjectAssembly.X86Subset

/-!
# Tail-call wrappers and interrupt entry stubs

Each listing below is a complete linked function that sets up registers or
pushes values and then jumps to, or falls through into, another function. For each one, executing
the certified bytes from any register file and stack transfers control out
of the function (not a fault) at the stated offset, with exactly the stated
register and stack effects; every other register is unchanged. The artifact
verifier checks that each jump's target is the named symbol.

Trusted: the X86Subset decoder and effects, the assembler and post-link
binding. The jump targets themselves are separate functions.
-/

namespace ProjectAssembly.TailWrappers

open ProjectAssembly.X86Subset
open ProjectAssembly.BootRangeBytes

/-- After two pushes, the first slot still holds the first value. -/
theorem two_slots_under (m : ByteMemory) (x v1 v2 : Nat) (hv1 : v1 < 18446744073709551616) :
    readLE (writeLE (writeLE m ((x % W64 + W64 - 8) % W64) 8 v1)
      (((x % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 v2) ((x % W64 + W64 - 8) % W64) 8 = v1 := by
  have hW : W64 = 18446744073709551616 := by decide
  rw [read_under _ _ _ _ (by rw [hW]; omega), read_pushed _ _ _ hv1]


/-- `isr_0`: push   0x0 ; push   0x0 ; jmp    b49 <isr_common> -/
def image_isr_0 : List Nat := [106, 0, 106, 0, 233, 103, 2, 0, 0]
theorem fetch_isr_0_0 : fetch image_isr_0 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_0_2 : fetch image_isr_0 2 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_0_4 : fetch image_isr_0 4 = some (.jmpRel32 615, 5) := by decide +kernel
theorem length_isr_0 : image_isr_0.length = 9 := by decide +kernel
theorem isr_0_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_0 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_0 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_0 4 (entry reg zf cf mem)).pc = 624 ∧
    (run image_isr_0 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_0 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_0 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 0 ∧
    (∀ i, i ≠ 4 → (run image_isr_0 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_0, fetch_isr_0_0, fetch_isr_0_2, fetch_isr_0_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_0, fetch_isr_0_0, fetch_isr_0_2, fetch_isr_0_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_0, fetch_isr_0_0, fetch_isr_0_2, fetch_isr_0_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_0, fetch_isr_0_0, fetch_isr_0_2, fetch_isr_0_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_0, fetch_isr_0_0, fetch_isr_0_2, fetch_isr_0_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_0, fetch_isr_0_0, fetch_isr_0_2, fetch_isr_0_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_0, fetch_isr_0_0, fetch_isr_0_2, fetch_isr_0_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_1`: push   0x0 ; push   0x1 ; jmp    b49 <isr_common> -/
def image_isr_1 : List Nat := [106, 0, 106, 1, 233, 94, 2, 0, 0]
theorem fetch_isr_1_0 : fetch image_isr_1 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_1_2 : fetch image_isr_1 2 = some (.pushImm 1, 2) := by decide +kernel
theorem fetch_isr_1_4 : fetch image_isr_1 4 = some (.jmpRel32 606, 5) := by decide +kernel
theorem length_isr_1 : image_isr_1.length = 9 := by decide +kernel
theorem isr_1_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_1 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_1 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_1 4 (entry reg zf cf mem)).pc = 615 ∧
    (run image_isr_1 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_1 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_1 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 1 ∧
    (∀ i, i ≠ 4 → (run image_isr_1 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_1, fetch_isr_1_0, fetch_isr_1_2, fetch_isr_1_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_1, fetch_isr_1_0, fetch_isr_1_2, fetch_isr_1_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_1, fetch_isr_1_0, fetch_isr_1_2, fetch_isr_1_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_1, fetch_isr_1_0, fetch_isr_1_2, fetch_isr_1_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_1, fetch_isr_1_0, fetch_isr_1_2, fetch_isr_1_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_1, fetch_isr_1_0, fetch_isr_1_2, fetch_isr_1_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_1, fetch_isr_1_0, fetch_isr_1_2, fetch_isr_1_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_2`: push   0x0 ; push   0x2 ; jmp    b49 <isr_common> -/
def image_isr_2 : List Nat := [106, 0, 106, 2, 233, 85, 2, 0, 0]
theorem fetch_isr_2_0 : fetch image_isr_2 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_2_2 : fetch image_isr_2 2 = some (.pushImm 2, 2) := by decide +kernel
theorem fetch_isr_2_4 : fetch image_isr_2 4 = some (.jmpRel32 597, 5) := by decide +kernel
theorem length_isr_2 : image_isr_2.length = 9 := by decide +kernel
theorem isr_2_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_2 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_2 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_2 4 (entry reg zf cf mem)).pc = 606 ∧
    (run image_isr_2 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_2 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_2 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 2 ∧
    (∀ i, i ≠ 4 → (run image_isr_2 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_2, fetch_isr_2_0, fetch_isr_2_2, fetch_isr_2_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_2, fetch_isr_2_0, fetch_isr_2_2, fetch_isr_2_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_2, fetch_isr_2_0, fetch_isr_2_2, fetch_isr_2_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_2, fetch_isr_2_0, fetch_isr_2_2, fetch_isr_2_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_2, fetch_isr_2_0, fetch_isr_2_2, fetch_isr_2_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_2, fetch_isr_2_0, fetch_isr_2_2, fetch_isr_2_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_2, fetch_isr_2_0, fetch_isr_2_2, fetch_isr_2_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_3`: push   0x0 ; push   0x3 ; jmp    b49 <isr_common> -/
def image_isr_3 : List Nat := [106, 0, 106, 3, 233, 76, 2, 0, 0]
theorem fetch_isr_3_0 : fetch image_isr_3 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_3_2 : fetch image_isr_3 2 = some (.pushImm 3, 2) := by decide +kernel
theorem fetch_isr_3_4 : fetch image_isr_3 4 = some (.jmpRel32 588, 5) := by decide +kernel
theorem length_isr_3 : image_isr_3.length = 9 := by decide +kernel
theorem isr_3_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_3 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_3 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_3 4 (entry reg zf cf mem)).pc = 597 ∧
    (run image_isr_3 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_3 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_3 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 3 ∧
    (∀ i, i ≠ 4 → (run image_isr_3 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_3, fetch_isr_3_0, fetch_isr_3_2, fetch_isr_3_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_3, fetch_isr_3_0, fetch_isr_3_2, fetch_isr_3_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_3, fetch_isr_3_0, fetch_isr_3_2, fetch_isr_3_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_3, fetch_isr_3_0, fetch_isr_3_2, fetch_isr_3_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_3, fetch_isr_3_0, fetch_isr_3_2, fetch_isr_3_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_3, fetch_isr_3_0, fetch_isr_3_2, fetch_isr_3_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_3, fetch_isr_3_0, fetch_isr_3_2, fetch_isr_3_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_4`: push   0x0 ; push   0x4 ; jmp    b49 <isr_common> -/
def image_isr_4 : List Nat := [106, 0, 106, 4, 233, 67, 2, 0, 0]
theorem fetch_isr_4_0 : fetch image_isr_4 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_4_2 : fetch image_isr_4 2 = some (.pushImm 4, 2) := by decide +kernel
theorem fetch_isr_4_4 : fetch image_isr_4 4 = some (.jmpRel32 579, 5) := by decide +kernel
theorem length_isr_4 : image_isr_4.length = 9 := by decide +kernel
theorem isr_4_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_4 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_4 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_4 4 (entry reg zf cf mem)).pc = 588 ∧
    (run image_isr_4 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_4 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_4 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 4 ∧
    (∀ i, i ≠ 4 → (run image_isr_4 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_4, fetch_isr_4_0, fetch_isr_4_2, fetch_isr_4_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_4, fetch_isr_4_0, fetch_isr_4_2, fetch_isr_4_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_4, fetch_isr_4_0, fetch_isr_4_2, fetch_isr_4_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_4, fetch_isr_4_0, fetch_isr_4_2, fetch_isr_4_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_4, fetch_isr_4_0, fetch_isr_4_2, fetch_isr_4_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_4, fetch_isr_4_0, fetch_isr_4_2, fetch_isr_4_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_4, fetch_isr_4_0, fetch_isr_4_2, fetch_isr_4_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_5`: push   0x0 ; push   0x5 ; jmp    b49 <isr_common> -/
def image_isr_5 : List Nat := [106, 0, 106, 5, 233, 58, 2, 0, 0]
theorem fetch_isr_5_0 : fetch image_isr_5 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_5_2 : fetch image_isr_5 2 = some (.pushImm 5, 2) := by decide +kernel
theorem fetch_isr_5_4 : fetch image_isr_5 4 = some (.jmpRel32 570, 5) := by decide +kernel
theorem length_isr_5 : image_isr_5.length = 9 := by decide +kernel
theorem isr_5_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_5 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_5 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_5 4 (entry reg zf cf mem)).pc = 579 ∧
    (run image_isr_5 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_5 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_5 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 5 ∧
    (∀ i, i ≠ 4 → (run image_isr_5 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_5, fetch_isr_5_0, fetch_isr_5_2, fetch_isr_5_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_5, fetch_isr_5_0, fetch_isr_5_2, fetch_isr_5_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_5, fetch_isr_5_0, fetch_isr_5_2, fetch_isr_5_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_5, fetch_isr_5_0, fetch_isr_5_2, fetch_isr_5_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_5, fetch_isr_5_0, fetch_isr_5_2, fetch_isr_5_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_5, fetch_isr_5_0, fetch_isr_5_2, fetch_isr_5_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_5, fetch_isr_5_0, fetch_isr_5_2, fetch_isr_5_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_6`: push   0x0 ; push   0x6 ; jmp    b49 <isr_common> -/
def image_isr_6 : List Nat := [106, 0, 106, 6, 233, 49, 2, 0, 0]
theorem fetch_isr_6_0 : fetch image_isr_6 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_6_2 : fetch image_isr_6 2 = some (.pushImm 6, 2) := by decide +kernel
theorem fetch_isr_6_4 : fetch image_isr_6 4 = some (.jmpRel32 561, 5) := by decide +kernel
theorem length_isr_6 : image_isr_6.length = 9 := by decide +kernel
theorem isr_6_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_6 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_6 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_6 4 (entry reg zf cf mem)).pc = 570 ∧
    (run image_isr_6 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_6 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_6 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 6 ∧
    (∀ i, i ≠ 4 → (run image_isr_6 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_6, fetch_isr_6_0, fetch_isr_6_2, fetch_isr_6_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_6, fetch_isr_6_0, fetch_isr_6_2, fetch_isr_6_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_6, fetch_isr_6_0, fetch_isr_6_2, fetch_isr_6_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_6, fetch_isr_6_0, fetch_isr_6_2, fetch_isr_6_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_6, fetch_isr_6_0, fetch_isr_6_2, fetch_isr_6_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_6, fetch_isr_6_0, fetch_isr_6_2, fetch_isr_6_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_6, fetch_isr_6_0, fetch_isr_6_2, fetch_isr_6_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_7`: push   0x0 ; push   0x7 ; jmp    b49 <isr_common> -/
def image_isr_7 : List Nat := [106, 0, 106, 7, 233, 40, 2, 0, 0]
theorem fetch_isr_7_0 : fetch image_isr_7 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_7_2 : fetch image_isr_7 2 = some (.pushImm 7, 2) := by decide +kernel
theorem fetch_isr_7_4 : fetch image_isr_7 4 = some (.jmpRel32 552, 5) := by decide +kernel
theorem length_isr_7 : image_isr_7.length = 9 := by decide +kernel
theorem isr_7_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_7 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_7 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_7 4 (entry reg zf cf mem)).pc = 561 ∧
    (run image_isr_7 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_7 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_7 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 7 ∧
    (∀ i, i ≠ 4 → (run image_isr_7 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_7, fetch_isr_7_0, fetch_isr_7_2, fetch_isr_7_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_7, fetch_isr_7_0, fetch_isr_7_2, fetch_isr_7_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_7, fetch_isr_7_0, fetch_isr_7_2, fetch_isr_7_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_7, fetch_isr_7_0, fetch_isr_7_2, fetch_isr_7_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_7, fetch_isr_7_0, fetch_isr_7_2, fetch_isr_7_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_7, fetch_isr_7_0, fetch_isr_7_2, fetch_isr_7_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_7, fetch_isr_7_0, fetch_isr_7_2, fetch_isr_7_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_8`: push   0x8 ; jmp    b49 <isr_common> -/
def image_isr_8 : List Nat := [106, 8, 233, 33, 2, 0, 0]
theorem fetch_isr_8_0 : fetch image_isr_8 0 = some (.pushImm 8, 2) := by decide +kernel
theorem fetch_isr_8_2 : fetch image_isr_8 2 = some (.jmpRel32 545, 5) := by decide +kernel
theorem length_isr_8 : image_isr_8.length = 7 := by decide +kernel
theorem isr_8_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_8 3 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_8 3 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_8 3 (entry reg zf cf mem)).pc = 552 ∧
    (run image_isr_8 3 (entry reg zf cf mem)).reg 4 = (reg 4 % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_8 3 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 8 ∧
    (∀ i, i ≠ 4 → (run image_isr_8 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_8, fetch_isr_8_0, fetch_isr_8_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_8, fetch_isr_8_0, fetch_isr_8_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_8, fetch_isr_8_0, fetch_isr_8_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_8, fetch_isr_8_0, fetch_isr_8_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_8, fetch_isr_8_0, fetch_isr_8_2, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_8, fetch_isr_8_0, fetch_isr_8_2, h4, read_pushed, two_slots_under]⟩

/-- `isr_9`: push   0x0 ; push   0x9 ; jmp    b49 <isr_common> -/
def image_isr_9 : List Nat := [106, 0, 106, 9, 233, 24, 2, 0, 0]
theorem fetch_isr_9_0 : fetch image_isr_9 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_9_2 : fetch image_isr_9 2 = some (.pushImm 9, 2) := by decide +kernel
theorem fetch_isr_9_4 : fetch image_isr_9 4 = some (.jmpRel32 536, 5) := by decide +kernel
theorem length_isr_9 : image_isr_9.length = 9 := by decide +kernel
theorem isr_9_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_9 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_9 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_9 4 (entry reg zf cf mem)).pc = 545 ∧
    (run image_isr_9 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_9 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_9 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 9 ∧
    (∀ i, i ≠ 4 → (run image_isr_9 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_9, fetch_isr_9_0, fetch_isr_9_2, fetch_isr_9_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_9, fetch_isr_9_0, fetch_isr_9_2, fetch_isr_9_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_9, fetch_isr_9_0, fetch_isr_9_2, fetch_isr_9_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_9, fetch_isr_9_0, fetch_isr_9_2, fetch_isr_9_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_9, fetch_isr_9_0, fetch_isr_9_2, fetch_isr_9_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_9, fetch_isr_9_0, fetch_isr_9_2, fetch_isr_9_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_9, fetch_isr_9_0, fetch_isr_9_2, fetch_isr_9_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_10`: push   0xa ; jmp    b49 <isr_common> -/
def image_isr_10 : List Nat := [106, 10, 233, 17, 2, 0, 0]
theorem fetch_isr_10_0 : fetch image_isr_10 0 = some (.pushImm 10, 2) := by decide +kernel
theorem fetch_isr_10_2 : fetch image_isr_10 2 = some (.jmpRel32 529, 5) := by decide +kernel
theorem length_isr_10 : image_isr_10.length = 7 := by decide +kernel
theorem isr_10_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_10 3 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_10 3 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_10 3 (entry reg zf cf mem)).pc = 536 ∧
    (run image_isr_10 3 (entry reg zf cf mem)).reg 4 = (reg 4 % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_10 3 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 10 ∧
    (∀ i, i ≠ 4 → (run image_isr_10 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_10, fetch_isr_10_0, fetch_isr_10_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_10, fetch_isr_10_0, fetch_isr_10_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_10, fetch_isr_10_0, fetch_isr_10_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_10, fetch_isr_10_0, fetch_isr_10_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_10, fetch_isr_10_0, fetch_isr_10_2, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_10, fetch_isr_10_0, fetch_isr_10_2, h4, read_pushed, two_slots_under]⟩

/-- `isr_11`: push   0xb ; jmp    b49 <isr_common> -/
def image_isr_11 : List Nat := [106, 11, 233, 10, 2, 0, 0]
theorem fetch_isr_11_0 : fetch image_isr_11 0 = some (.pushImm 11, 2) := by decide +kernel
theorem fetch_isr_11_2 : fetch image_isr_11 2 = some (.jmpRel32 522, 5) := by decide +kernel
theorem length_isr_11 : image_isr_11.length = 7 := by decide +kernel
theorem isr_11_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_11 3 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_11 3 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_11 3 (entry reg zf cf mem)).pc = 529 ∧
    (run image_isr_11 3 (entry reg zf cf mem)).reg 4 = (reg 4 % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_11 3 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 11 ∧
    (∀ i, i ≠ 4 → (run image_isr_11 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_11, fetch_isr_11_0, fetch_isr_11_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_11, fetch_isr_11_0, fetch_isr_11_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_11, fetch_isr_11_0, fetch_isr_11_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_11, fetch_isr_11_0, fetch_isr_11_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_11, fetch_isr_11_0, fetch_isr_11_2, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_11, fetch_isr_11_0, fetch_isr_11_2, h4, read_pushed, two_slots_under]⟩

/-- `isr_12`: push   0xc ; jmp    b49 <isr_common> -/
def image_isr_12 : List Nat := [106, 12, 233, 3, 2, 0, 0]
theorem fetch_isr_12_0 : fetch image_isr_12 0 = some (.pushImm 12, 2) := by decide +kernel
theorem fetch_isr_12_2 : fetch image_isr_12 2 = some (.jmpRel32 515, 5) := by decide +kernel
theorem length_isr_12 : image_isr_12.length = 7 := by decide +kernel
theorem isr_12_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_12 3 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_12 3 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_12 3 (entry reg zf cf mem)).pc = 522 ∧
    (run image_isr_12 3 (entry reg zf cf mem)).reg 4 = (reg 4 % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_12 3 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 12 ∧
    (∀ i, i ≠ 4 → (run image_isr_12 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_12, fetch_isr_12_0, fetch_isr_12_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_12, fetch_isr_12_0, fetch_isr_12_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_12, fetch_isr_12_0, fetch_isr_12_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_12, fetch_isr_12_0, fetch_isr_12_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_12, fetch_isr_12_0, fetch_isr_12_2, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_12, fetch_isr_12_0, fetch_isr_12_2, h4, read_pushed, two_slots_under]⟩

/-- `isr_13`: push   0xd ; jmp    b49 <isr_common> -/
def image_isr_13 : List Nat := [106, 13, 233, 252, 1, 0, 0]
theorem fetch_isr_13_0 : fetch image_isr_13 0 = some (.pushImm 13, 2) := by decide +kernel
theorem fetch_isr_13_2 : fetch image_isr_13 2 = some (.jmpRel32 508, 5) := by decide +kernel
theorem length_isr_13 : image_isr_13.length = 7 := by decide +kernel
theorem isr_13_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_13 3 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_13 3 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_13 3 (entry reg zf cf mem)).pc = 515 ∧
    (run image_isr_13 3 (entry reg zf cf mem)).reg 4 = (reg 4 % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_13 3 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 13 ∧
    (∀ i, i ≠ 4 → (run image_isr_13 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_13, fetch_isr_13_0, fetch_isr_13_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_13, fetch_isr_13_0, fetch_isr_13_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_13, fetch_isr_13_0, fetch_isr_13_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_13, fetch_isr_13_0, fetch_isr_13_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_13, fetch_isr_13_0, fetch_isr_13_2, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_13, fetch_isr_13_0, fetch_isr_13_2, h4, read_pushed, two_slots_under]⟩

/-- `isr_14`: push   0xe ; jmp    b49 <isr_common> -/
def image_isr_14 : List Nat := [106, 14, 233, 245, 1, 0, 0]
theorem fetch_isr_14_0 : fetch image_isr_14 0 = some (.pushImm 14, 2) := by decide +kernel
theorem fetch_isr_14_2 : fetch image_isr_14 2 = some (.jmpRel32 501, 5) := by decide +kernel
theorem length_isr_14 : image_isr_14.length = 7 := by decide +kernel
theorem isr_14_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_14 3 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_14 3 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_14 3 (entry reg zf cf mem)).pc = 508 ∧
    (run image_isr_14 3 (entry reg zf cf mem)).reg 4 = (reg 4 % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_14 3 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 14 ∧
    (∀ i, i ≠ 4 → (run image_isr_14 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_14, fetch_isr_14_0, fetch_isr_14_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_14, fetch_isr_14_0, fetch_isr_14_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_14, fetch_isr_14_0, fetch_isr_14_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_14, fetch_isr_14_0, fetch_isr_14_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_14, fetch_isr_14_0, fetch_isr_14_2, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_14, fetch_isr_14_0, fetch_isr_14_2, h4, read_pushed, two_slots_under]⟩

/-- `isr_15`: push   0x0 ; push   0xf ; jmp    b49 <isr_common> -/
def image_isr_15 : List Nat := [106, 0, 106, 15, 233, 236, 1, 0, 0]
theorem fetch_isr_15_0 : fetch image_isr_15 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_15_2 : fetch image_isr_15 2 = some (.pushImm 15, 2) := by decide +kernel
theorem fetch_isr_15_4 : fetch image_isr_15 4 = some (.jmpRel32 492, 5) := by decide +kernel
theorem length_isr_15 : image_isr_15.length = 9 := by decide +kernel
theorem isr_15_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_15 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_15 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_15 4 (entry reg zf cf mem)).pc = 501 ∧
    (run image_isr_15 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_15 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_15 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 15 ∧
    (∀ i, i ≠ 4 → (run image_isr_15 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_15, fetch_isr_15_0, fetch_isr_15_2, fetch_isr_15_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_15, fetch_isr_15_0, fetch_isr_15_2, fetch_isr_15_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_15, fetch_isr_15_0, fetch_isr_15_2, fetch_isr_15_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_15, fetch_isr_15_0, fetch_isr_15_2, fetch_isr_15_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_15, fetch_isr_15_0, fetch_isr_15_2, fetch_isr_15_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_15, fetch_isr_15_0, fetch_isr_15_2, fetch_isr_15_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_15, fetch_isr_15_0, fetch_isr_15_2, fetch_isr_15_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_16`: push   0x0 ; push   0x10 ; jmp    b49 <isr_common> -/
def image_isr_16 : List Nat := [106, 0, 106, 16, 233, 227, 1, 0, 0]
theorem fetch_isr_16_0 : fetch image_isr_16 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_16_2 : fetch image_isr_16 2 = some (.pushImm 16, 2) := by decide +kernel
theorem fetch_isr_16_4 : fetch image_isr_16 4 = some (.jmpRel32 483, 5) := by decide +kernel
theorem length_isr_16 : image_isr_16.length = 9 := by decide +kernel
theorem isr_16_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_16 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_16 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_16 4 (entry reg zf cf mem)).pc = 492 ∧
    (run image_isr_16 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_16 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_16 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 16 ∧
    (∀ i, i ≠ 4 → (run image_isr_16 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_16, fetch_isr_16_0, fetch_isr_16_2, fetch_isr_16_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_16, fetch_isr_16_0, fetch_isr_16_2, fetch_isr_16_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_16, fetch_isr_16_0, fetch_isr_16_2, fetch_isr_16_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_16, fetch_isr_16_0, fetch_isr_16_2, fetch_isr_16_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_16, fetch_isr_16_0, fetch_isr_16_2, fetch_isr_16_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_16, fetch_isr_16_0, fetch_isr_16_2, fetch_isr_16_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_16, fetch_isr_16_0, fetch_isr_16_2, fetch_isr_16_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_17`: push   0x11 ; jmp    b49 <isr_common> -/
def image_isr_17 : List Nat := [106, 17, 233, 220, 1, 0, 0]
theorem fetch_isr_17_0 : fetch image_isr_17 0 = some (.pushImm 17, 2) := by decide +kernel
theorem fetch_isr_17_2 : fetch image_isr_17 2 = some (.jmpRel32 476, 5) := by decide +kernel
theorem length_isr_17 : image_isr_17.length = 7 := by decide +kernel
theorem isr_17_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_17 3 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_17 3 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_17 3 (entry reg zf cf mem)).pc = 483 ∧
    (run image_isr_17 3 (entry reg zf cf mem)).reg 4 = (reg 4 % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_17 3 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 17 ∧
    (∀ i, i ≠ 4 → (run image_isr_17 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_17, fetch_isr_17_0, fetch_isr_17_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_17, fetch_isr_17_0, fetch_isr_17_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_17, fetch_isr_17_0, fetch_isr_17_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_17, fetch_isr_17_0, fetch_isr_17_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_17, fetch_isr_17_0, fetch_isr_17_2, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_17, fetch_isr_17_0, fetch_isr_17_2, h4, read_pushed, two_slots_under]⟩

/-- `isr_18`: push   0x0 ; push   0x12 ; jmp    b49 <isr_common> -/
def image_isr_18 : List Nat := [106, 0, 106, 18, 233, 211, 1, 0, 0]
theorem fetch_isr_18_0 : fetch image_isr_18 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_18_2 : fetch image_isr_18 2 = some (.pushImm 18, 2) := by decide +kernel
theorem fetch_isr_18_4 : fetch image_isr_18 4 = some (.jmpRel32 467, 5) := by decide +kernel
theorem length_isr_18 : image_isr_18.length = 9 := by decide +kernel
theorem isr_18_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_18 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_18 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_18 4 (entry reg zf cf mem)).pc = 476 ∧
    (run image_isr_18 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_18 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_18 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 18 ∧
    (∀ i, i ≠ 4 → (run image_isr_18 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_18, fetch_isr_18_0, fetch_isr_18_2, fetch_isr_18_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_18, fetch_isr_18_0, fetch_isr_18_2, fetch_isr_18_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_18, fetch_isr_18_0, fetch_isr_18_2, fetch_isr_18_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_18, fetch_isr_18_0, fetch_isr_18_2, fetch_isr_18_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_18, fetch_isr_18_0, fetch_isr_18_2, fetch_isr_18_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_18, fetch_isr_18_0, fetch_isr_18_2, fetch_isr_18_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_18, fetch_isr_18_0, fetch_isr_18_2, fetch_isr_18_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_19`: push   0x0 ; push   0x13 ; jmp    b49 <isr_common> -/
def image_isr_19 : List Nat := [106, 0, 106, 19, 233, 202, 1, 0, 0]
theorem fetch_isr_19_0 : fetch image_isr_19 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_19_2 : fetch image_isr_19 2 = some (.pushImm 19, 2) := by decide +kernel
theorem fetch_isr_19_4 : fetch image_isr_19 4 = some (.jmpRel32 458, 5) := by decide +kernel
theorem length_isr_19 : image_isr_19.length = 9 := by decide +kernel
theorem isr_19_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_19 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_19 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_19 4 (entry reg zf cf mem)).pc = 467 ∧
    (run image_isr_19 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_19 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_19 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 19 ∧
    (∀ i, i ≠ 4 → (run image_isr_19 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_19, fetch_isr_19_0, fetch_isr_19_2, fetch_isr_19_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_19, fetch_isr_19_0, fetch_isr_19_2, fetch_isr_19_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_19, fetch_isr_19_0, fetch_isr_19_2, fetch_isr_19_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_19, fetch_isr_19_0, fetch_isr_19_2, fetch_isr_19_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_19, fetch_isr_19_0, fetch_isr_19_2, fetch_isr_19_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_19, fetch_isr_19_0, fetch_isr_19_2, fetch_isr_19_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_19, fetch_isr_19_0, fetch_isr_19_2, fetch_isr_19_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_20`: push   0x0 ; push   0x14 ; jmp    b49 <isr_common> -/
def image_isr_20 : List Nat := [106, 0, 106, 20, 233, 193, 1, 0, 0]
theorem fetch_isr_20_0 : fetch image_isr_20 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_20_2 : fetch image_isr_20 2 = some (.pushImm 20, 2) := by decide +kernel
theorem fetch_isr_20_4 : fetch image_isr_20 4 = some (.jmpRel32 449, 5) := by decide +kernel
theorem length_isr_20 : image_isr_20.length = 9 := by decide +kernel
theorem isr_20_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_20 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_20 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_20 4 (entry reg zf cf mem)).pc = 458 ∧
    (run image_isr_20 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_20 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_20 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 20 ∧
    (∀ i, i ≠ 4 → (run image_isr_20 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_20, fetch_isr_20_0, fetch_isr_20_2, fetch_isr_20_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_20, fetch_isr_20_0, fetch_isr_20_2, fetch_isr_20_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_20, fetch_isr_20_0, fetch_isr_20_2, fetch_isr_20_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_20, fetch_isr_20_0, fetch_isr_20_2, fetch_isr_20_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_20, fetch_isr_20_0, fetch_isr_20_2, fetch_isr_20_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_20, fetch_isr_20_0, fetch_isr_20_2, fetch_isr_20_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_20, fetch_isr_20_0, fetch_isr_20_2, fetch_isr_20_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_21`: push   0x15 ; jmp    b49 <isr_common> -/
def image_isr_21 : List Nat := [106, 21, 233, 186, 1, 0, 0]
theorem fetch_isr_21_0 : fetch image_isr_21 0 = some (.pushImm 21, 2) := by decide +kernel
theorem fetch_isr_21_2 : fetch image_isr_21 2 = some (.jmpRel32 442, 5) := by decide +kernel
theorem length_isr_21 : image_isr_21.length = 7 := by decide +kernel
theorem isr_21_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_21 3 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_21 3 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_21 3 (entry reg zf cf mem)).pc = 449 ∧
    (run image_isr_21 3 (entry reg zf cf mem)).reg 4 = (reg 4 % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_21 3 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 21 ∧
    (∀ i, i ≠ 4 → (run image_isr_21 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_21, fetch_isr_21_0, fetch_isr_21_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_21, fetch_isr_21_0, fetch_isr_21_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_21, fetch_isr_21_0, fetch_isr_21_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_21, fetch_isr_21_0, fetch_isr_21_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_21, fetch_isr_21_0, fetch_isr_21_2, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_21, fetch_isr_21_0, fetch_isr_21_2, h4, read_pushed, two_slots_under]⟩

/-- `isr_22`: push   0x0 ; push   0x16 ; jmp    b49 <isr_common> -/
def image_isr_22 : List Nat := [106, 0, 106, 22, 233, 177, 1, 0, 0]
theorem fetch_isr_22_0 : fetch image_isr_22 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_22_2 : fetch image_isr_22 2 = some (.pushImm 22, 2) := by decide +kernel
theorem fetch_isr_22_4 : fetch image_isr_22 4 = some (.jmpRel32 433, 5) := by decide +kernel
theorem length_isr_22 : image_isr_22.length = 9 := by decide +kernel
theorem isr_22_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_22 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_22 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_22 4 (entry reg zf cf mem)).pc = 442 ∧
    (run image_isr_22 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_22 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_22 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 22 ∧
    (∀ i, i ≠ 4 → (run image_isr_22 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_22, fetch_isr_22_0, fetch_isr_22_2, fetch_isr_22_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_22, fetch_isr_22_0, fetch_isr_22_2, fetch_isr_22_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_22, fetch_isr_22_0, fetch_isr_22_2, fetch_isr_22_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_22, fetch_isr_22_0, fetch_isr_22_2, fetch_isr_22_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_22, fetch_isr_22_0, fetch_isr_22_2, fetch_isr_22_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_22, fetch_isr_22_0, fetch_isr_22_2, fetch_isr_22_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_22, fetch_isr_22_0, fetch_isr_22_2, fetch_isr_22_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_23`: push   0x0 ; push   0x17 ; jmp    b49 <isr_common> -/
def image_isr_23 : List Nat := [106, 0, 106, 23, 233, 168, 1, 0, 0]
theorem fetch_isr_23_0 : fetch image_isr_23 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_23_2 : fetch image_isr_23 2 = some (.pushImm 23, 2) := by decide +kernel
theorem fetch_isr_23_4 : fetch image_isr_23 4 = some (.jmpRel32 424, 5) := by decide +kernel
theorem length_isr_23 : image_isr_23.length = 9 := by decide +kernel
theorem isr_23_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_23 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_23 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_23 4 (entry reg zf cf mem)).pc = 433 ∧
    (run image_isr_23 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_23 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_23 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 23 ∧
    (∀ i, i ≠ 4 → (run image_isr_23 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_23, fetch_isr_23_0, fetch_isr_23_2, fetch_isr_23_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_23, fetch_isr_23_0, fetch_isr_23_2, fetch_isr_23_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_23, fetch_isr_23_0, fetch_isr_23_2, fetch_isr_23_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_23, fetch_isr_23_0, fetch_isr_23_2, fetch_isr_23_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_23, fetch_isr_23_0, fetch_isr_23_2, fetch_isr_23_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_23, fetch_isr_23_0, fetch_isr_23_2, fetch_isr_23_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_23, fetch_isr_23_0, fetch_isr_23_2, fetch_isr_23_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_24`: push   0x0 ; push   0x18 ; jmp    b49 <isr_common> -/
def image_isr_24 : List Nat := [106, 0, 106, 24, 233, 159, 1, 0, 0]
theorem fetch_isr_24_0 : fetch image_isr_24 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_24_2 : fetch image_isr_24 2 = some (.pushImm 24, 2) := by decide +kernel
theorem fetch_isr_24_4 : fetch image_isr_24 4 = some (.jmpRel32 415, 5) := by decide +kernel
theorem length_isr_24 : image_isr_24.length = 9 := by decide +kernel
theorem isr_24_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_24 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_24 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_24 4 (entry reg zf cf mem)).pc = 424 ∧
    (run image_isr_24 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_24 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_24 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 24 ∧
    (∀ i, i ≠ 4 → (run image_isr_24 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_24, fetch_isr_24_0, fetch_isr_24_2, fetch_isr_24_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_24, fetch_isr_24_0, fetch_isr_24_2, fetch_isr_24_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_24, fetch_isr_24_0, fetch_isr_24_2, fetch_isr_24_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_24, fetch_isr_24_0, fetch_isr_24_2, fetch_isr_24_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_24, fetch_isr_24_0, fetch_isr_24_2, fetch_isr_24_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_24, fetch_isr_24_0, fetch_isr_24_2, fetch_isr_24_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_24, fetch_isr_24_0, fetch_isr_24_2, fetch_isr_24_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_25`: push   0x0 ; push   0x19 ; jmp    b49 <isr_common> -/
def image_isr_25 : List Nat := [106, 0, 106, 25, 233, 150, 1, 0, 0]
theorem fetch_isr_25_0 : fetch image_isr_25 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_25_2 : fetch image_isr_25 2 = some (.pushImm 25, 2) := by decide +kernel
theorem fetch_isr_25_4 : fetch image_isr_25 4 = some (.jmpRel32 406, 5) := by decide +kernel
theorem length_isr_25 : image_isr_25.length = 9 := by decide +kernel
theorem isr_25_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_25 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_25 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_25 4 (entry reg zf cf mem)).pc = 415 ∧
    (run image_isr_25 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_25 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_25 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 25 ∧
    (∀ i, i ≠ 4 → (run image_isr_25 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_25, fetch_isr_25_0, fetch_isr_25_2, fetch_isr_25_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_25, fetch_isr_25_0, fetch_isr_25_2, fetch_isr_25_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_25, fetch_isr_25_0, fetch_isr_25_2, fetch_isr_25_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_25, fetch_isr_25_0, fetch_isr_25_2, fetch_isr_25_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_25, fetch_isr_25_0, fetch_isr_25_2, fetch_isr_25_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_25, fetch_isr_25_0, fetch_isr_25_2, fetch_isr_25_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_25, fetch_isr_25_0, fetch_isr_25_2, fetch_isr_25_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_26`: push   0x0 ; push   0x1a ; jmp    b49 <isr_common> -/
def image_isr_26 : List Nat := [106, 0, 106, 26, 233, 141, 1, 0, 0]
theorem fetch_isr_26_0 : fetch image_isr_26 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_26_2 : fetch image_isr_26 2 = some (.pushImm 26, 2) := by decide +kernel
theorem fetch_isr_26_4 : fetch image_isr_26 4 = some (.jmpRel32 397, 5) := by decide +kernel
theorem length_isr_26 : image_isr_26.length = 9 := by decide +kernel
theorem isr_26_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_26 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_26 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_26 4 (entry reg zf cf mem)).pc = 406 ∧
    (run image_isr_26 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_26 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_26 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 26 ∧
    (∀ i, i ≠ 4 → (run image_isr_26 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_26, fetch_isr_26_0, fetch_isr_26_2, fetch_isr_26_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_26, fetch_isr_26_0, fetch_isr_26_2, fetch_isr_26_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_26, fetch_isr_26_0, fetch_isr_26_2, fetch_isr_26_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_26, fetch_isr_26_0, fetch_isr_26_2, fetch_isr_26_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_26, fetch_isr_26_0, fetch_isr_26_2, fetch_isr_26_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_26, fetch_isr_26_0, fetch_isr_26_2, fetch_isr_26_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_26, fetch_isr_26_0, fetch_isr_26_2, fetch_isr_26_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_27`: push   0x0 ; push   0x1b ; jmp    b49 <isr_common> -/
def image_isr_27 : List Nat := [106, 0, 106, 27, 233, 132, 1, 0, 0]
theorem fetch_isr_27_0 : fetch image_isr_27 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_27_2 : fetch image_isr_27 2 = some (.pushImm 27, 2) := by decide +kernel
theorem fetch_isr_27_4 : fetch image_isr_27 4 = some (.jmpRel32 388, 5) := by decide +kernel
theorem length_isr_27 : image_isr_27.length = 9 := by decide +kernel
theorem isr_27_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_27 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_27 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_27 4 (entry reg zf cf mem)).pc = 397 ∧
    (run image_isr_27 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_27 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_27 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 27 ∧
    (∀ i, i ≠ 4 → (run image_isr_27 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_27, fetch_isr_27_0, fetch_isr_27_2, fetch_isr_27_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_27, fetch_isr_27_0, fetch_isr_27_2, fetch_isr_27_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_27, fetch_isr_27_0, fetch_isr_27_2, fetch_isr_27_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_27, fetch_isr_27_0, fetch_isr_27_2, fetch_isr_27_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_27, fetch_isr_27_0, fetch_isr_27_2, fetch_isr_27_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_27, fetch_isr_27_0, fetch_isr_27_2, fetch_isr_27_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_27, fetch_isr_27_0, fetch_isr_27_2, fetch_isr_27_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_28`: push   0x0 ; push   0x1c ; jmp    b49 <isr_common> -/
def image_isr_28 : List Nat := [106, 0, 106, 28, 233, 123, 1, 0, 0]
theorem fetch_isr_28_0 : fetch image_isr_28 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_28_2 : fetch image_isr_28 2 = some (.pushImm 28, 2) := by decide +kernel
theorem fetch_isr_28_4 : fetch image_isr_28 4 = some (.jmpRel32 379, 5) := by decide +kernel
theorem length_isr_28 : image_isr_28.length = 9 := by decide +kernel
theorem isr_28_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_28 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_28 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_28 4 (entry reg zf cf mem)).pc = 388 ∧
    (run image_isr_28 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_28 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_28 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 28 ∧
    (∀ i, i ≠ 4 → (run image_isr_28 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_28, fetch_isr_28_0, fetch_isr_28_2, fetch_isr_28_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_28, fetch_isr_28_0, fetch_isr_28_2, fetch_isr_28_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_28, fetch_isr_28_0, fetch_isr_28_2, fetch_isr_28_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_28, fetch_isr_28_0, fetch_isr_28_2, fetch_isr_28_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_28, fetch_isr_28_0, fetch_isr_28_2, fetch_isr_28_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_28, fetch_isr_28_0, fetch_isr_28_2, fetch_isr_28_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_28, fetch_isr_28_0, fetch_isr_28_2, fetch_isr_28_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_29`: push   0x1d ; jmp    b49 <isr_common> -/
def image_isr_29 : List Nat := [106, 29, 233, 116, 1, 0, 0]
theorem fetch_isr_29_0 : fetch image_isr_29 0 = some (.pushImm 29, 2) := by decide +kernel
theorem fetch_isr_29_2 : fetch image_isr_29 2 = some (.jmpRel32 372, 5) := by decide +kernel
theorem length_isr_29 : image_isr_29.length = 7 := by decide +kernel
theorem isr_29_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_29 3 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_29 3 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_29 3 (entry reg zf cf mem)).pc = 379 ∧
    (run image_isr_29 3 (entry reg zf cf mem)).reg 4 = (reg 4 % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_29 3 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 29 ∧
    (∀ i, i ≠ 4 → (run image_isr_29 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_29, fetch_isr_29_0, fetch_isr_29_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_29, fetch_isr_29_0, fetch_isr_29_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_29, fetch_isr_29_0, fetch_isr_29_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_29, fetch_isr_29_0, fetch_isr_29_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_29, fetch_isr_29_0, fetch_isr_29_2, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_29, fetch_isr_29_0, fetch_isr_29_2, h4, read_pushed, two_slots_under]⟩

/-- `isr_30`: push   0x1e ; jmp    b49 <isr_common> -/
def image_isr_30 : List Nat := [106, 30, 233, 109, 1, 0, 0]
theorem fetch_isr_30_0 : fetch image_isr_30 0 = some (.pushImm 30, 2) := by decide +kernel
theorem fetch_isr_30_2 : fetch image_isr_30 2 = some (.jmpRel32 365, 5) := by decide +kernel
theorem length_isr_30 : image_isr_30.length = 7 := by decide +kernel
theorem isr_30_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_30 3 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_30 3 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_30 3 (entry reg zf cf mem)).pc = 372 ∧
    (run image_isr_30 3 (entry reg zf cf mem)).reg 4 = (reg 4 % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_30 3 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 30 ∧
    (∀ i, i ≠ 4 → (run image_isr_30 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_30, fetch_isr_30_0, fetch_isr_30_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_30, fetch_isr_30_0, fetch_isr_30_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_30, fetch_isr_30_0, fetch_isr_30_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_30, fetch_isr_30_0, fetch_isr_30_2, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_30, fetch_isr_30_0, fetch_isr_30_2, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_30, fetch_isr_30_0, fetch_isr_30_2, h4, read_pushed, two_slots_under]⟩

/-- `isr_31`: push   0x0 ; push   0x1f ; jmp    b49 <isr_common> -/
def image_isr_31 : List Nat := [106, 0, 106, 31, 233, 100, 1, 0, 0]
theorem fetch_isr_31_0 : fetch image_isr_31 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_31_2 : fetch image_isr_31 2 = some (.pushImm 31, 2) := by decide +kernel
theorem fetch_isr_31_4 : fetch image_isr_31 4 = some (.jmpRel32 356, 5) := by decide +kernel
theorem length_isr_31 : image_isr_31.length = 9 := by decide +kernel
theorem isr_31_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_31 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_31 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_31 4 (entry reg zf cf mem)).pc = 365 ∧
    (run image_isr_31 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_31 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_31 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 31 ∧
    (∀ i, i ≠ 4 → (run image_isr_31 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_31, fetch_isr_31_0, fetch_isr_31_2, fetch_isr_31_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_31, fetch_isr_31_0, fetch_isr_31_2, fetch_isr_31_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_31, fetch_isr_31_0, fetch_isr_31_2, fetch_isr_31_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_31, fetch_isr_31_0, fetch_isr_31_2, fetch_isr_31_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_31, fetch_isr_31_0, fetch_isr_31_2, fetch_isr_31_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_31, fetch_isr_31_0, fetch_isr_31_2, fetch_isr_31_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_31, fetch_isr_31_0, fetch_isr_31_2, fetch_isr_31_4, h4, read_pushed, two_slots_under]⟩

/-- `isr_tlb_ipi`: push   0x0 ; push   0xf1 ; jmp    b49 <isr_common> -/
def image_isr_tlb_ipi : List Nat := [106, 0, 104, 241, 0, 0, 0, 233, 88, 1, 0, 0]
theorem fetch_isr_tlb_ipi_0 : fetch image_isr_tlb_ipi 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_tlb_ipi_2 : fetch image_isr_tlb_ipi 2 = some (.pushImm 241, 5) := by decide +kernel
theorem fetch_isr_tlb_ipi_7 : fetch image_isr_tlb_ipi 7 = some (.jmpRel32 344, 5) := by decide +kernel
theorem length_isr_tlb_ipi : image_isr_tlb_ipi.length = 12 := by decide +kernel
theorem isr_tlb_ipi_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_tlb_ipi 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_tlb_ipi 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_tlb_ipi 4 (entry reg zf cf mem)).pc = 356 ∧
    (run image_isr_tlb_ipi 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_tlb_ipi 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_tlb_ipi 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 241 ∧
    (∀ i, i ≠ 4 → (run image_isr_tlb_ipi 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_tlb_ipi, fetch_isr_tlb_ipi_0, fetch_isr_tlb_ipi_2, fetch_isr_tlb_ipi_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_tlb_ipi, fetch_isr_tlb_ipi_0, fetch_isr_tlb_ipi_2, fetch_isr_tlb_ipi_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_tlb_ipi, fetch_isr_tlb_ipi_0, fetch_isr_tlb_ipi_2, fetch_isr_tlb_ipi_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_tlb_ipi, fetch_isr_tlb_ipi_0, fetch_isr_tlb_ipi_2, fetch_isr_tlb_ipi_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_tlb_ipi, fetch_isr_tlb_ipi_0, fetch_isr_tlb_ipi_2, fetch_isr_tlb_ipi_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_tlb_ipi, fetch_isr_tlb_ipi_0, fetch_isr_tlb_ipi_2, fetch_isr_tlb_ipi_7, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_tlb_ipi, fetch_isr_tlb_ipi_0, fetch_isr_tlb_ipi_2, fetch_isr_tlb_ipi_7, h4, read_pushed, two_slots_under]⟩

/-- `isr_user_syscall`: push   0x0 ; push   0x80 ; jmp    b49 <isr_common> -/
def image_isr_user_syscall : List Nat := [106, 0, 104, 128, 0, 0, 0, 233, 76, 1, 0, 0]
theorem fetch_isr_user_syscall_0 : fetch image_isr_user_syscall 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_user_syscall_2 : fetch image_isr_user_syscall 2 = some (.pushImm 128, 5) := by decide +kernel
theorem fetch_isr_user_syscall_7 : fetch image_isr_user_syscall 7 = some (.jmpRel32 332, 5) := by decide +kernel
theorem length_isr_user_syscall : image_isr_user_syscall.length = 12 := by decide +kernel
theorem isr_user_syscall_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_user_syscall 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_user_syscall 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_user_syscall 4 (entry reg zf cf mem)).pc = 344 ∧
    (run image_isr_user_syscall 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_user_syscall 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_user_syscall 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 128 ∧
    (∀ i, i ≠ 4 → (run image_isr_user_syscall 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_user_syscall, fetch_isr_user_syscall_0, fetch_isr_user_syscall_2, fetch_isr_user_syscall_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_user_syscall, fetch_isr_user_syscall_0, fetch_isr_user_syscall_2, fetch_isr_user_syscall_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_user_syscall, fetch_isr_user_syscall_0, fetch_isr_user_syscall_2, fetch_isr_user_syscall_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_user_syscall, fetch_isr_user_syscall_0, fetch_isr_user_syscall_2, fetch_isr_user_syscall_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_user_syscall, fetch_isr_user_syscall_0, fetch_isr_user_syscall_2, fetch_isr_user_syscall_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_user_syscall, fetch_isr_user_syscall_0, fetch_isr_user_syscall_2, fetch_isr_user_syscall_7, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_user_syscall, fetch_isr_user_syscall_0, fetch_isr_user_syscall_2, fetch_isr_user_syscall_7, h4, read_pushed, two_slots_under]⟩

/-- `isr_default`: push   0x0 ; push   0xff ; jmp    b49 <isr_common> -/
def image_isr_default : List Nat := [106, 0, 104, 255, 0, 0, 0, 233, 64, 1, 0, 0]
theorem fetch_isr_default_0 : fetch image_isr_default 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_default_2 : fetch image_isr_default 2 = some (.pushImm 255, 5) := by decide +kernel
theorem fetch_isr_default_7 : fetch image_isr_default 7 = some (.jmpRel32 320, 5) := by decide +kernel
theorem length_isr_default : image_isr_default.length = 12 := by decide +kernel
theorem isr_default_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_default 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_default 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_default 4 (entry reg zf cf mem)).pc = 332 ∧
    (run image_isr_default 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_default 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_default 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 255 ∧
    (∀ i, i ≠ 4 → (run image_isr_default 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_default, fetch_isr_default_0, fetch_isr_default_2, fetch_isr_default_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_default, fetch_isr_default_0, fetch_isr_default_2, fetch_isr_default_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_default, fetch_isr_default_0, fetch_isr_default_2, fetch_isr_default_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_default, fetch_isr_default_0, fetch_isr_default_2, fetch_isr_default_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_default, fetch_isr_default_0, fetch_isr_default_2, fetch_isr_default_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_default, fetch_isr_default_0, fetch_isr_default_2, fetch_isr_default_7, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_default, fetch_isr_default_0, fetch_isr_default_2, fetch_isr_default_7, h4, read_pushed, two_slots_under]⟩

/-- `isr_timer_irq32`: push   0x0 ; push   0x20 ; jmp    a79 <isr_timer_irq_common> -/
def image_isr_timer_irq32 : List Nat := [106, 0, 106, 32, 235, 0]
theorem fetch_isr_timer_irq32_0 : fetch image_isr_timer_irq32 0 = some (.pushImm 0, 2) := by decide +kernel
theorem fetch_isr_timer_irq32_2 : fetch image_isr_timer_irq32 2 = some (.pushImm 32, 2) := by decide +kernel
theorem fetch_isr_timer_irq32_4 : fetch image_isr_timer_irq32 4 = some (.jcc .always 0, 2) := by decide +kernel
theorem length_isr_timer_irq32 : image_isr_timer_irq32.length = 6 := by decide +kernel
theorem isr_timer_irq32_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_isr_timer_irq32 4 (entry reg zf cf mem)).exited = true ∧
    (run image_isr_timer_irq32 4 (entry reg zf cf mem)).fault = false ∧
    (run image_isr_timer_irq32 4 (entry reg zf cf mem)).pc = 6 ∧
    (run image_isr_timer_irq32 4 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    readLE (run image_isr_timer_irq32 4 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = 0 ∧
    readLE (run image_isr_timer_irq32 4 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = 32 ∧
    (∀ i, i ≠ 4 → (run image_isr_timer_irq32 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_isr_timer_irq32, fetch_isr_timer_irq32_0, fetch_isr_timer_irq32_2, fetch_isr_timer_irq32_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_timer_irq32, fetch_isr_timer_irq32_0, fetch_isr_timer_irq32_2, fetch_isr_timer_irq32_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_timer_irq32, fetch_isr_timer_irq32_0, fetch_isr_timer_irq32_2, fetch_isr_timer_irq32_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_timer_irq32, fetch_isr_timer_irq32_0, fetch_isr_timer_irq32_2, fetch_isr_timer_irq32_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_timer_irq32, fetch_isr_timer_irq32_0, fetch_isr_timer_irq32_2, fetch_isr_timer_irq32_4, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_isr_timer_irq32, fetch_isr_timer_irq32_0, fetch_isr_timer_irq32_2, fetch_isr_timer_irq32_4, read_pushed, two_slots_under],
    fun i h4 => by simp [run, step, entry, setReg, taken, length_isr_timer_irq32, fetch_isr_timer_irq32_0, fetch_isr_timer_irq32_2, fetch_isr_timer_irq32_4, h4, read_pushed, two_slots_under]⟩

/-- `ap_trampoline_resources_map`: mov    r10d,0x0 ; jmp    1219 <ap_trampoline_resources_map_entry> -/
def image_ap_trampoline_resources_map : List Nat := [65, 186, 0, 0, 0, 0, 235, 24]
theorem fetch_ap_trampoline_resources_map_0 : fetch image_ap_trampoline_resources_map 0 = some (.movR32Imm 10 0, 6) := by decide +kernel
theorem fetch_ap_trampoline_resources_map_6 : fetch image_ap_trampoline_resources_map 6 = some (.jcc .always 24, 2) := by decide +kernel
theorem length_ap_trampoline_resources_map : image_ap_trampoline_resources_map.length = 8 := by decide +kernel
theorem ap_trampoline_resources_map_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ap_trampoline_resources_map 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ap_trampoline_resources_map 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ap_trampoline_resources_map 3 (entry reg zf cf mem)).pc = 32 ∧
    (run image_ap_trampoline_resources_map 3 (entry reg zf cf mem)).reg 10 = 0 ∧
    (∀ i, i ≠ 10 → (run image_ap_trampoline_resources_map 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map, fetch_ap_trampoline_resources_map_0, fetch_ap_trampoline_resources_map_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map, fetch_ap_trampoline_resources_map_0, fetch_ap_trampoline_resources_map_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map, fetch_ap_trampoline_resources_map_0, fetch_ap_trampoline_resources_map_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map, fetch_ap_trampoline_resources_map_0, fetch_ap_trampoline_resources_map_6],
    fun i h10 => by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map, fetch_ap_trampoline_resources_map_0, fetch_ap_trampoline_resources_map_6, h10]⟩

/-- `ap_trampoline_resources_map_recover`: mov    r10d,0x1 ; jmp    1219 <ap_trampoline_resources_map_entry> -/
def image_ap_trampoline_resources_map_recover : List Nat := [65, 186, 1, 0, 0, 0, 235, 16]
theorem fetch_ap_trampoline_resources_map_recover_0 : fetch image_ap_trampoline_resources_map_recover 0 = some (.movR32Imm 10 1, 6) := by decide +kernel
theorem fetch_ap_trampoline_resources_map_recover_6 : fetch image_ap_trampoline_resources_map_recover 6 = some (.jcc .always 16, 2) := by decide +kernel
theorem length_ap_trampoline_resources_map_recover : image_ap_trampoline_resources_map_recover.length = 8 := by decide +kernel
theorem ap_trampoline_resources_map_recover_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ap_trampoline_resources_map_recover 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ap_trampoline_resources_map_recover 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ap_trampoline_resources_map_recover 3 (entry reg zf cf mem)).pc = 24 ∧
    (run image_ap_trampoline_resources_map_recover 3 (entry reg zf cf mem)).reg 10 = 1 ∧
    (∀ i, i ≠ 10 → (run image_ap_trampoline_resources_map_recover 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map_recover, fetch_ap_trampoline_resources_map_recover_0, fetch_ap_trampoline_resources_map_recover_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map_recover, fetch_ap_trampoline_resources_map_recover_0, fetch_ap_trampoline_resources_map_recover_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map_recover, fetch_ap_trampoline_resources_map_recover_0, fetch_ap_trampoline_resources_map_recover_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map_recover, fetch_ap_trampoline_resources_map_recover_0, fetch_ap_trampoline_resources_map_recover_6],
    fun i h10 => by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map_recover, fetch_ap_trampoline_resources_map_recover_0, fetch_ap_trampoline_resources_map_recover_6, h10]⟩

/-- `ap_trampoline_resources_ledger_recover`: mov    r10d,0x2 ; jmp    1219 <ap_trampoline_resources_map_entry> -/
def image_ap_trampoline_resources_ledger_recover : List Nat := [65, 186, 2, 0, 0, 0, 235, 8]
theorem fetch_ap_trampoline_resources_ledger_recover_0 : fetch image_ap_trampoline_resources_ledger_recover 0 = some (.movR32Imm 10 2, 6) := by decide +kernel
theorem fetch_ap_trampoline_resources_ledger_recover_6 : fetch image_ap_trampoline_resources_ledger_recover 6 = some (.jcc .always 8, 2) := by decide +kernel
theorem length_ap_trampoline_resources_ledger_recover : image_ap_trampoline_resources_ledger_recover.length = 8 := by decide +kernel
theorem ap_trampoline_resources_ledger_recover_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ap_trampoline_resources_ledger_recover 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ap_trampoline_resources_ledger_recover 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ap_trampoline_resources_ledger_recover 3 (entry reg zf cf mem)).pc = 16 ∧
    (run image_ap_trampoline_resources_ledger_recover 3 (entry reg zf cf mem)).reg 10 = 2 ∧
    (∀ i, i ≠ 10 → (run image_ap_trampoline_resources_ledger_recover 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_ledger_recover, fetch_ap_trampoline_resources_ledger_recover_0, fetch_ap_trampoline_resources_ledger_recover_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_ledger_recover, fetch_ap_trampoline_resources_ledger_recover_0, fetch_ap_trampoline_resources_ledger_recover_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_ledger_recover, fetch_ap_trampoline_resources_ledger_recover_0, fetch_ap_trampoline_resources_ledger_recover_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_ledger_recover, fetch_ap_trampoline_resources_ledger_recover_0, fetch_ap_trampoline_resources_ledger_recover_6],
    fun i h10 => by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_ledger_recover, fetch_ap_trampoline_resources_ledger_recover_0, fetch_ap_trampoline_resources_ledger_recover_6, h10]⟩

/-- `ap_trampoline_resources_map_rollback_recover`: mov    r10d,0x3 ; jmp    1219 <ap_trampoline_resources_map_entry> -/
def image_ap_trampoline_resources_map_rollback_recover : List Nat := [65, 186, 3, 0, 0, 0, 235, 0]
theorem fetch_ap_trampoline_resources_map_rollback_recover_0 : fetch image_ap_trampoline_resources_map_rollback_recover 0 = some (.movR32Imm 10 3, 6) := by decide +kernel
theorem fetch_ap_trampoline_resources_map_rollback_recover_6 : fetch image_ap_trampoline_resources_map_rollback_recover 6 = some (.jcc .always 0, 2) := by decide +kernel
theorem length_ap_trampoline_resources_map_rollback_recover : image_ap_trampoline_resources_map_rollback_recover.length = 8 := by decide +kernel
theorem ap_trampoline_resources_map_rollback_recover_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ap_trampoline_resources_map_rollback_recover 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ap_trampoline_resources_map_rollback_recover 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ap_trampoline_resources_map_rollback_recover 3 (entry reg zf cf mem)).pc = 8 ∧
    (run image_ap_trampoline_resources_map_rollback_recover 3 (entry reg zf cf mem)).reg 10 = 3 ∧
    (∀ i, i ≠ 10 → (run image_ap_trampoline_resources_map_rollback_recover 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map_rollback_recover, fetch_ap_trampoline_resources_map_rollback_recover_0, fetch_ap_trampoline_resources_map_rollback_recover_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map_rollback_recover, fetch_ap_trampoline_resources_map_rollback_recover_0, fetch_ap_trampoline_resources_map_rollback_recover_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map_rollback_recover, fetch_ap_trampoline_resources_map_rollback_recover_0, fetch_ap_trampoline_resources_map_rollback_recover_6],
    by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map_rollback_recover, fetch_ap_trampoline_resources_map_rollback_recover_0, fetch_ap_trampoline_resources_map_rollback_recover_6],
    fun i h10 => by simp [run, step, entry, setReg, taken, length_ap_trampoline_resources_map_rollback_recover, fetch_ap_trampoline_resources_map_rollback_recover_0, fetch_ap_trampoline_resources_map_rollback_recover_6, h10]⟩

/-- `ext4_namespace_build`: xor    esi,esi ; jmp    45f <ext4_namespace_build_impl> -/
def image_ext4_namespace_build : List Nat := [49, 246, 235, 47]
theorem fetch_ext4_namespace_build_0 : fetch image_ext4_namespace_build 0 = some (.xorR32R32 6 6, 2) := by decide +kernel
theorem fetch_ext4_namespace_build_2 : fetch image_ext4_namespace_build 2 = some (.jcc .always 47, 2) := by decide +kernel
theorem length_ext4_namespace_build : image_ext4_namespace_build.length = 4 := by decide +kernel
theorem ext4_namespace_build_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_namespace_build 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_namespace_build 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_namespace_build 3 (entry reg zf cf mem)).pc = 51 ∧
    (run image_ext4_namespace_build 3 (entry reg zf cf mem)).reg 6 = 0 ∧
    (∀ i, i ≠ 6 → (run image_ext4_namespace_build 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_namespace_build, fetch_ext4_namespace_build_0, fetch_ext4_namespace_build_2],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build, fetch_ext4_namespace_build_0, fetch_ext4_namespace_build_2],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build, fetch_ext4_namespace_build_0, fetch_ext4_namespace_build_2],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build, fetch_ext4_namespace_build_0, fetch_ext4_namespace_build_2],
    fun i h6 => by simp [run, step, entry, setReg, taken, length_ext4_namespace_build, fetch_ext4_namespace_build_0, fetch_ext4_namespace_build_2, h6]⟩

/-- `ext4_namespace_build_lazy`: mov    esi,0x1 ; jmp    45f <ext4_namespace_build_impl> -/
def image_ext4_namespace_build_lazy : List Nat := [190, 1, 0, 0, 0, 235, 40]
theorem fetch_ext4_namespace_build_lazy_0 : fetch image_ext4_namespace_build_lazy 0 = some (.movR32Imm 6 1, 5) := by decide +kernel
theorem fetch_ext4_namespace_build_lazy_5 : fetch image_ext4_namespace_build_lazy 5 = some (.jcc .always 40, 2) := by decide +kernel
theorem length_ext4_namespace_build_lazy : image_ext4_namespace_build_lazy.length = 7 := by decide +kernel
theorem ext4_namespace_build_lazy_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_namespace_build_lazy 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_namespace_build_lazy 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_namespace_build_lazy 3 (entry reg zf cf mem)).pc = 47 ∧
    (run image_ext4_namespace_build_lazy 3 (entry reg zf cf mem)).reg 6 = 1 ∧
    (∀ i, i ≠ 6 → (run image_ext4_namespace_build_lazy 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_lazy, fetch_ext4_namespace_build_lazy_0, fetch_ext4_namespace_build_lazy_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_lazy, fetch_ext4_namespace_build_lazy_0, fetch_ext4_namespace_build_lazy_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_lazy, fetch_ext4_namespace_build_lazy_0, fetch_ext4_namespace_build_lazy_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_lazy, fetch_ext4_namespace_build_lazy_0, fetch_ext4_namespace_build_lazy_5],
    fun i h6 => by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_lazy, fetch_ext4_namespace_build_lazy_0, fetch_ext4_namespace_build_lazy_5, h6]⟩

/-- `ext4_namespace_build_sparse`: mov    esi,0x3 ; jmp    45f <ext4_namespace_build_impl> -/
def image_ext4_namespace_build_sparse : List Nat := [190, 3, 0, 0, 0, 235, 33]
theorem fetch_ext4_namespace_build_sparse_0 : fetch image_ext4_namespace_build_sparse 0 = some (.movR32Imm 6 3, 5) := by decide +kernel
theorem fetch_ext4_namespace_build_sparse_5 : fetch image_ext4_namespace_build_sparse 5 = some (.jcc .always 33, 2) := by decide +kernel
theorem length_ext4_namespace_build_sparse : image_ext4_namespace_build_sparse.length = 7 := by decide +kernel
theorem ext4_namespace_build_sparse_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_namespace_build_sparse 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_namespace_build_sparse 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_namespace_build_sparse 3 (entry reg zf cf mem)).pc = 40 ∧
    (run image_ext4_namespace_build_sparse 3 (entry reg zf cf mem)).reg 6 = 3 ∧
    (∀ i, i ≠ 6 → (run image_ext4_namespace_build_sparse 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_sparse, fetch_ext4_namespace_build_sparse_0, fetch_ext4_namespace_build_sparse_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_sparse, fetch_ext4_namespace_build_sparse_0, fetch_ext4_namespace_build_sparse_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_sparse, fetch_ext4_namespace_build_sparse_0, fetch_ext4_namespace_build_sparse_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_sparse, fetch_ext4_namespace_build_sparse_0, fetch_ext4_namespace_build_sparse_5],
    fun i h6 => by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_sparse, fetch_ext4_namespace_build_sparse_0, fetch_ext4_namespace_build_sparse_5, h6]⟩

/-- `ext4_namespace_build_lazy_directories`: mov    esi,0x5 ; jmp    45f <ext4_namespace_build_impl> -/
def image_ext4_namespace_build_lazy_directories : List Nat := [190, 5, 0, 0, 0, 235, 26]
theorem fetch_ext4_namespace_build_lazy_directories_0 : fetch image_ext4_namespace_build_lazy_directories 0 = some (.movR32Imm 6 5, 5) := by decide +kernel
theorem fetch_ext4_namespace_build_lazy_directories_5 : fetch image_ext4_namespace_build_lazy_directories 5 = some (.jcc .always 26, 2) := by decide +kernel
theorem length_ext4_namespace_build_lazy_directories : image_ext4_namespace_build_lazy_directories.length = 7 := by decide +kernel
theorem ext4_namespace_build_lazy_directories_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_namespace_build_lazy_directories 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_namespace_build_lazy_directories 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_namespace_build_lazy_directories 3 (entry reg zf cf mem)).pc = 33 ∧
    (run image_ext4_namespace_build_lazy_directories 3 (entry reg zf cf mem)).reg 6 = 5 ∧
    (∀ i, i ≠ 6 → (run image_ext4_namespace_build_lazy_directories 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_lazy_directories, fetch_ext4_namespace_build_lazy_directories_0, fetch_ext4_namespace_build_lazy_directories_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_lazy_directories, fetch_ext4_namespace_build_lazy_directories_0, fetch_ext4_namespace_build_lazy_directories_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_lazy_directories, fetch_ext4_namespace_build_lazy_directories_0, fetch_ext4_namespace_build_lazy_directories_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_lazy_directories, fetch_ext4_namespace_build_lazy_directories_0, fetch_ext4_namespace_build_lazy_directories_5],
    fun i h6 => by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_lazy_directories, fetch_ext4_namespace_build_lazy_directories_0, fetch_ext4_namespace_build_lazy_directories_5, h6]⟩

/-- `ext4_namespace_build_deferred_directories`: mov    esi,0x7 ; jmp    45f <ext4_namespace_build_impl> -/
def image_ext4_namespace_build_deferred_directories : List Nat := [190, 7, 0, 0, 0, 235, 19]
theorem fetch_ext4_namespace_build_deferred_directories_0 : fetch image_ext4_namespace_build_deferred_directories 0 = some (.movR32Imm 6 7, 5) := by decide +kernel
theorem fetch_ext4_namespace_build_deferred_directories_5 : fetch image_ext4_namespace_build_deferred_directories 5 = some (.jcc .always 19, 2) := by decide +kernel
theorem length_ext4_namespace_build_deferred_directories : image_ext4_namespace_build_deferred_directories.length = 7 := by decide +kernel
theorem ext4_namespace_build_deferred_directories_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_namespace_build_deferred_directories 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_namespace_build_deferred_directories 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_namespace_build_deferred_directories 3 (entry reg zf cf mem)).pc = 26 ∧
    (run image_ext4_namespace_build_deferred_directories 3 (entry reg zf cf mem)).reg 6 = 7 ∧
    (∀ i, i ≠ 6 → (run image_ext4_namespace_build_deferred_directories 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_deferred_directories, fetch_ext4_namespace_build_deferred_directories_0, fetch_ext4_namespace_build_deferred_directories_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_deferred_directories, fetch_ext4_namespace_build_deferred_directories_0, fetch_ext4_namespace_build_deferred_directories_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_deferred_directories, fetch_ext4_namespace_build_deferred_directories_0, fetch_ext4_namespace_build_deferred_directories_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_deferred_directories, fetch_ext4_namespace_build_deferred_directories_0, fetch_ext4_namespace_build_deferred_directories_5],
    fun i h6 => by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_deferred_directories, fetch_ext4_namespace_build_deferred_directories_0, fetch_ext4_namespace_build_deferred_directories_5, h6]⟩

/-- `ext4_namespace_build_metadata`: mov    esi,0x15 ; jmp    45f <ext4_namespace_build_impl> -/
def image_ext4_namespace_build_metadata : List Nat := [190, 21, 0, 0, 0, 235, 12]
theorem fetch_ext4_namespace_build_metadata_0 : fetch image_ext4_namespace_build_metadata 0 = some (.movR32Imm 6 21, 5) := by decide +kernel
theorem fetch_ext4_namespace_build_metadata_5 : fetch image_ext4_namespace_build_metadata 5 = some (.jcc .always 12, 2) := by decide +kernel
theorem length_ext4_namespace_build_metadata : image_ext4_namespace_build_metadata.length = 7 := by decide +kernel
theorem ext4_namespace_build_metadata_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_namespace_build_metadata 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_namespace_build_metadata 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_namespace_build_metadata 3 (entry reg zf cf mem)).pc = 19 ∧
    (run image_ext4_namespace_build_metadata 3 (entry reg zf cf mem)).reg 6 = 21 ∧
    (∀ i, i ≠ 6 → (run image_ext4_namespace_build_metadata 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_metadata, fetch_ext4_namespace_build_metadata_0, fetch_ext4_namespace_build_metadata_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_metadata, fetch_ext4_namespace_build_metadata_0, fetch_ext4_namespace_build_metadata_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_metadata, fetch_ext4_namespace_build_metadata_0, fetch_ext4_namespace_build_metadata_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_metadata, fetch_ext4_namespace_build_metadata_0, fetch_ext4_namespace_build_metadata_5],
    fun i h6 => by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_metadata, fetch_ext4_namespace_build_metadata_0, fetch_ext4_namespace_build_metadata_5, h6]⟩

/-- `ext4_namespace_build_sparse_metadata`: mov    esi,0x17 ; jmp    45f <ext4_namespace_build_impl> -/
def image_ext4_namespace_build_sparse_metadata : List Nat := [190, 23, 0, 0, 0, 235, 5]
theorem fetch_ext4_namespace_build_sparse_metadata_0 : fetch image_ext4_namespace_build_sparse_metadata 0 = some (.movR32Imm 6 23, 5) := by decide +kernel
theorem fetch_ext4_namespace_build_sparse_metadata_5 : fetch image_ext4_namespace_build_sparse_metadata 5 = some (.jcc .always 5, 2) := by decide +kernel
theorem length_ext4_namespace_build_sparse_metadata : image_ext4_namespace_build_sparse_metadata.length = 7 := by decide +kernel
theorem ext4_namespace_build_sparse_metadata_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_namespace_build_sparse_metadata 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_namespace_build_sparse_metadata 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_namespace_build_sparse_metadata 3 (entry reg zf cf mem)).pc = 12 ∧
    (run image_ext4_namespace_build_sparse_metadata 3 (entry reg zf cf mem)).reg 6 = 23 ∧
    (∀ i, i ≠ 6 → (run image_ext4_namespace_build_sparse_metadata 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_sparse_metadata, fetch_ext4_namespace_build_sparse_metadata_0, fetch_ext4_namespace_build_sparse_metadata_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_sparse_metadata, fetch_ext4_namespace_build_sparse_metadata_0, fetch_ext4_namespace_build_sparse_metadata_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_sparse_metadata, fetch_ext4_namespace_build_sparse_metadata_0, fetch_ext4_namespace_build_sparse_metadata_5],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_sparse_metadata, fetch_ext4_namespace_build_sparse_metadata_0, fetch_ext4_namespace_build_sparse_metadata_5],
    fun i h6 => by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_sparse_metadata, fetch_ext4_namespace_build_sparse_metadata_0, fetch_ext4_namespace_build_sparse_metadata_5, h6]⟩

/-- `ext4_discover_regular_row`: mov    ecx,0x1 ; jmp    921 <ext4_discover_row_impl> -/
def image_ext4_discover_regular_row : List Nat := [185, 1, 0, 0, 0, 235, 12]
theorem fetch_ext4_discover_regular_row_0 : fetch image_ext4_discover_regular_row 0 = some (.movR32Imm 1 1, 5) := by decide +kernel
theorem fetch_ext4_discover_regular_row_5 : fetch image_ext4_discover_regular_row 5 = some (.jcc .always 12, 2) := by decide +kernel
theorem length_ext4_discover_regular_row : image_ext4_discover_regular_row.length = 7 := by decide +kernel
theorem ext4_discover_regular_row_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_discover_regular_row 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_discover_regular_row 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_discover_regular_row 3 (entry reg zf cf mem)).pc = 19 ∧
    (run image_ext4_discover_regular_row 3 (entry reg zf cf mem)).reg 1 = 1 ∧
    (∀ i, i ≠ 1 → (run image_ext4_discover_regular_row 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_discover_regular_row, fetch_ext4_discover_regular_row_0, fetch_ext4_discover_regular_row_5],
    by simp [run, step, entry, setReg, taken, length_ext4_discover_regular_row, fetch_ext4_discover_regular_row_0, fetch_ext4_discover_regular_row_5],
    by simp [run, step, entry, setReg, taken, length_ext4_discover_regular_row, fetch_ext4_discover_regular_row_0, fetch_ext4_discover_regular_row_5],
    by simp [run, step, entry, setReg, taken, length_ext4_discover_regular_row, fetch_ext4_discover_regular_row_0, fetch_ext4_discover_regular_row_5],
    fun i h1 => by simp [run, step, entry, setReg, taken, length_ext4_discover_regular_row, fetch_ext4_discover_regular_row_0, fetch_ext4_discover_regular_row_5, h1]⟩

/-- `ext4_discover_directory_row`: mov    ecx,0x2 ; jmp    921 <ext4_discover_row_impl> -/
def image_ext4_discover_directory_row : List Nat := [185, 2, 0, 0, 0, 235, 5]
theorem fetch_ext4_discover_directory_row_0 : fetch image_ext4_discover_directory_row 0 = some (.movR32Imm 1 2, 5) := by decide +kernel
theorem fetch_ext4_discover_directory_row_5 : fetch image_ext4_discover_directory_row 5 = some (.jcc .always 5, 2) := by decide +kernel
theorem length_ext4_discover_directory_row : image_ext4_discover_directory_row.length = 7 := by decide +kernel
theorem ext4_discover_directory_row_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_discover_directory_row 3 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_discover_directory_row 3 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_discover_directory_row 3 (entry reg zf cf mem)).pc = 12 ∧
    (run image_ext4_discover_directory_row 3 (entry reg zf cf mem)).reg 1 = 2 ∧
    (∀ i, i ≠ 1 → (run image_ext4_discover_directory_row 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_discover_directory_row, fetch_ext4_discover_directory_row_0, fetch_ext4_discover_directory_row_5],
    by simp [run, step, entry, setReg, taken, length_ext4_discover_directory_row, fetch_ext4_discover_directory_row_0, fetch_ext4_discover_directory_row_5],
    by simp [run, step, entry, setReg, taken, length_ext4_discover_directory_row, fetch_ext4_discover_directory_row_0, fetch_ext4_discover_directory_row_5],
    by simp [run, step, entry, setReg, taken, length_ext4_discover_directory_row, fetch_ext4_discover_directory_row_0, fetch_ext4_discover_directory_row_5],
    fun i h1 => by simp [run, step, entry, setReg, taken, length_ext4_discover_directory_row, fetch_ext4_discover_directory_row_0, fetch_ext4_discover_directory_row_5, h1]⟩

/-- `ext4_reclaim_regular_rows`: jmp    b63 <ext4_reclaim_metadata_rows> -/
def image_ext4_reclaim_regular_rows : List Nat := [235, 0]
theorem fetch_ext4_reclaim_regular_rows_0 : fetch image_ext4_reclaim_regular_rows 0 = some (.jcc .always 0, 2) := by decide +kernel
theorem length_ext4_reclaim_regular_rows : image_ext4_reclaim_regular_rows.length = 2 := by decide +kernel
theorem ext4_reclaim_regular_rows_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_reclaim_regular_rows 2 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_reclaim_regular_rows 2 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_reclaim_regular_rows 2 (entry reg zf cf mem)).pc = 2 ∧
    (∀ i, (run image_ext4_reclaim_regular_rows 2 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_reclaim_regular_rows, fetch_ext4_reclaim_regular_rows_0],
    by simp [run, step, entry, setReg, taken, length_ext4_reclaim_regular_rows, fetch_ext4_reclaim_regular_rows_0],
    by simp [run, step, entry, setReg, taken, length_ext4_reclaim_regular_rows, fetch_ext4_reclaim_regular_rows_0],
    fun i => by simp [run, step, entry, setReg, taken, length_ext4_reclaim_regular_rows, fetch_ext4_reclaim_regular_rows_0]⟩

/-- `cache_policy_range_is_mtrr_uc`: push   rbx ; push   rbp ; mov    ebp,0x0 ; jmp    d9f <cache_policy_range_type_common> -/
def image_cache_policy_range_is_mtrr_uc : List Nat := [83, 85, 189, 0, 0, 0, 0, 235, 7]
theorem fetch_cache_policy_range_is_mtrr_uc_0 : fetch image_cache_policy_range_is_mtrr_uc 0 = some (.push 3, 1) := by decide +kernel
theorem fetch_cache_policy_range_is_mtrr_uc_1 : fetch image_cache_policy_range_is_mtrr_uc 1 = some (.push 5, 1) := by decide +kernel
theorem fetch_cache_policy_range_is_mtrr_uc_2 : fetch image_cache_policy_range_is_mtrr_uc 2 = some (.movR32Imm 5 0, 5) := by decide +kernel
theorem fetch_cache_policy_range_is_mtrr_uc_7 : fetch image_cache_policy_range_is_mtrr_uc 7 = some (.jcc .always 7, 2) := by decide +kernel
theorem length_cache_policy_range_is_mtrr_uc : image_cache_policy_range_is_mtrr_uc.length = 9 := by decide +kernel
theorem cache_policy_range_is_mtrr_uc_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_cache_policy_range_is_mtrr_uc 5 (entry reg zf cf mem)).exited = true ∧
    (run image_cache_policy_range_is_mtrr_uc 5 (entry reg zf cf mem)).fault = false ∧
    (run image_cache_policy_range_is_mtrr_uc 5 (entry reg zf cf mem)).pc = 16 ∧
    (run image_cache_policy_range_is_mtrr_uc 5 (entry reg zf cf mem)).reg 4 = ((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64 ∧
    (run image_cache_policy_range_is_mtrr_uc 5 (entry reg zf cf mem)).reg 5 = 0 ∧
    readLE (run image_cache_policy_range_is_mtrr_uc 5 (entry reg zf cf mem)).mem ((reg 4 % W64 + W64 - 8) % W64) 8 = reg 3 % W64 ∧
    readLE (run image_cache_policy_range_is_mtrr_uc 5 (entry reg zf cf mem)).mem (((reg 4 % W64 + W64 - 8) % W64 + W64 - 8) % W64) 8 = reg 5 % W64 ∧
    (∀ i, i ≠ 4 → i ≠ 5 → (run image_cache_policy_range_is_mtrr_uc 5 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_cache_policy_range_is_mtrr_uc, fetch_cache_policy_range_is_mtrr_uc_0, fetch_cache_policy_range_is_mtrr_uc_1, fetch_cache_policy_range_is_mtrr_uc_2, fetch_cache_policy_range_is_mtrr_uc_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_cache_policy_range_is_mtrr_uc, fetch_cache_policy_range_is_mtrr_uc_0, fetch_cache_policy_range_is_mtrr_uc_1, fetch_cache_policy_range_is_mtrr_uc_2, fetch_cache_policy_range_is_mtrr_uc_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_cache_policy_range_is_mtrr_uc, fetch_cache_policy_range_is_mtrr_uc_0, fetch_cache_policy_range_is_mtrr_uc_1, fetch_cache_policy_range_is_mtrr_uc_2, fetch_cache_policy_range_is_mtrr_uc_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_cache_policy_range_is_mtrr_uc, fetch_cache_policy_range_is_mtrr_uc_0, fetch_cache_policy_range_is_mtrr_uc_1, fetch_cache_policy_range_is_mtrr_uc_2, fetch_cache_policy_range_is_mtrr_uc_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_cache_policy_range_is_mtrr_uc, fetch_cache_policy_range_is_mtrr_uc_0, fetch_cache_policy_range_is_mtrr_uc_1, fetch_cache_policy_range_is_mtrr_uc_2, fetch_cache_policy_range_is_mtrr_uc_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_cache_policy_range_is_mtrr_uc, fetch_cache_policy_range_is_mtrr_uc_0, fetch_cache_policy_range_is_mtrr_uc_1, fetch_cache_policy_range_is_mtrr_uc_2, fetch_cache_policy_range_is_mtrr_uc_7, read_pushed, two_slots_under],
    by simp [run, step, entry, setReg, taken, length_cache_policy_range_is_mtrr_uc, fetch_cache_policy_range_is_mtrr_uc_0, fetch_cache_policy_range_is_mtrr_uc_1, fetch_cache_policy_range_is_mtrr_uc_2, fetch_cache_policy_range_is_mtrr_uc_7, read_pushed, two_slots_under],
    fun i h4 h5 => by simp [run, step, entry, setReg, taken, length_cache_policy_range_is_mtrr_uc, fetch_cache_policy_range_is_mtrr_uc_0, fetch_cache_policy_range_is_mtrr_uc_1, fetch_cache_policy_range_is_mtrr_uc_2, fetch_cache_policy_range_is_mtrr_uc_7, h4, h5, read_pushed, two_slots_under]⟩

/-- `direct_map_install_preflight`: xor    esi,esi ; jmp    62e <direct_map_install_preflight_impl> -/
def image_direct_map_install_preflight : List Nat := [49, 246, 235, 4]
theorem fetch_direct_map_install_preflight_0 : fetch image_direct_map_install_preflight 0 = some (.xorR32R32 6 6, 2) := by decide +kernel
theorem fetch_direct_map_install_preflight_2 : fetch image_direct_map_install_preflight 2 = some (.jcc .always 4, 2) := by decide +kernel
theorem length_direct_map_install_preflight : image_direct_map_install_preflight.length = 4 := by decide +kernel
theorem direct_map_install_preflight_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_direct_map_install_preflight 3 (entry reg zf cf mem)).exited = true ∧
    (run image_direct_map_install_preflight 3 (entry reg zf cf mem)).fault = false ∧
    (run image_direct_map_install_preflight 3 (entry reg zf cf mem)).pc = 8 ∧
    (run image_direct_map_install_preflight 3 (entry reg zf cf mem)).reg 6 = 0 ∧
    (∀ i, i ≠ 6 → (run image_direct_map_install_preflight 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_direct_map_install_preflight, fetch_direct_map_install_preflight_0, fetch_direct_map_install_preflight_2],
    by simp [run, step, entry, setReg, taken, length_direct_map_install_preflight, fetch_direct_map_install_preflight_0, fetch_direct_map_install_preflight_2],
    by simp [run, step, entry, setReg, taken, length_direct_map_install_preflight, fetch_direct_map_install_preflight_0, fetch_direct_map_install_preflight_2],
    by simp [run, step, entry, setReg, taken, length_direct_map_install_preflight, fetch_direct_map_install_preflight_0, fetch_direct_map_install_preflight_2],
    fun i h6 => by simp [run, step, entry, setReg, taken, length_direct_map_install_preflight, fetch_direct_map_install_preflight_0, fetch_direct_map_install_preflight_2, h6]⟩

/-- `direct_map_install_preflight_locked`: xor    esi,esi ; jmp    62e <direct_map_install_preflight_impl> -/
def image_direct_map_install_preflight_locked : List Nat := [49, 246, 235, 0]
theorem fetch_direct_map_install_preflight_locked_0 : fetch image_direct_map_install_preflight_locked 0 = some (.xorR32R32 6 6, 2) := by decide +kernel
theorem fetch_direct_map_install_preflight_locked_2 : fetch image_direct_map_install_preflight_locked 2 = some (.jcc .always 0, 2) := by decide +kernel
theorem length_direct_map_install_preflight_locked : image_direct_map_install_preflight_locked.length = 4 := by decide +kernel
theorem direct_map_install_preflight_locked_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_direct_map_install_preflight_locked 3 (entry reg zf cf mem)).exited = true ∧
    (run image_direct_map_install_preflight_locked 3 (entry reg zf cf mem)).fault = false ∧
    (run image_direct_map_install_preflight_locked 3 (entry reg zf cf mem)).pc = 4 ∧
    (run image_direct_map_install_preflight_locked 3 (entry reg zf cf mem)).reg 6 = 0 ∧
    (∀ i, i ≠ 6 → (run image_direct_map_install_preflight_locked 3 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_direct_map_install_preflight_locked, fetch_direct_map_install_preflight_locked_0, fetch_direct_map_install_preflight_locked_2],
    by simp [run, step, entry, setReg, taken, length_direct_map_install_preflight_locked, fetch_direct_map_install_preflight_locked_0, fetch_direct_map_install_preflight_locked_2],
    by simp [run, step, entry, setReg, taken, length_direct_map_install_preflight_locked, fetch_direct_map_install_preflight_locked_0, fetch_direct_map_install_preflight_locked_2],
    by simp [run, step, entry, setReg, taken, length_direct_map_install_preflight_locked, fetch_direct_map_install_preflight_locked_0, fetch_direct_map_install_preflight_locked_2],
    fun i h6 => by simp [run, step, entry, setReg, taken, length_direct_map_install_preflight_locked, fetch_direct_map_install_preflight_locked_0, fetch_direct_map_install_preflight_locked_2, h6]⟩

/-- `page_allocator_mapping_resolve_direct_alias_one`: mov    rdx,rsi ; mov    esi,0x1 ; jmp    23f1 <page_allocator_mapping_resolve_direct_alias> -/
def image_page_allocator_mapping_resolve_direct_alias_one : List Nat := [72, 137, 242, 190, 1, 0, 0, 0, 233, 224, 253, 255, 255]
theorem fetch_page_allocator_mapping_resolve_direct_alias_one_0 : fetch image_page_allocator_mapping_resolve_direct_alias_one 0 = some (.movR64R64 2 6, 3) := by decide +kernel
theorem fetch_page_allocator_mapping_resolve_direct_alias_one_3 : fetch image_page_allocator_mapping_resolve_direct_alias_one 3 = some (.movR32Imm 6 1, 5) := by decide +kernel
theorem fetch_page_allocator_mapping_resolve_direct_alias_one_8 : fetch image_page_allocator_mapping_resolve_direct_alias_one 8 = some (.jmpRel32 4294966752, 5) := by decide +kernel
theorem length_page_allocator_mapping_resolve_direct_alias_one : image_page_allocator_mapping_resolve_direct_alias_one.length = 13 := by decide +kernel
theorem page_allocator_mapping_resolve_direct_alias_one_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_page_allocator_mapping_resolve_direct_alias_one 4 (entry reg zf cf mem)).exited = true ∧
    (run image_page_allocator_mapping_resolve_direct_alias_one 4 (entry reg zf cf mem)).fault = false ∧
    (run image_page_allocator_mapping_resolve_direct_alias_one 4 (entry reg zf cf mem)).pc = 4294966765 ∧
    (run image_page_allocator_mapping_resolve_direct_alias_one 4 (entry reg zf cf mem)).reg 2 = reg 6 % W64 ∧
    (run image_page_allocator_mapping_resolve_direct_alias_one 4 (entry reg zf cf mem)).reg 6 = 1 ∧
    (∀ i, i ≠ 2 → i ≠ 6 → (run image_page_allocator_mapping_resolve_direct_alias_one 4 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_page_allocator_mapping_resolve_direct_alias_one, fetch_page_allocator_mapping_resolve_direct_alias_one_0, fetch_page_allocator_mapping_resolve_direct_alias_one_3, fetch_page_allocator_mapping_resolve_direct_alias_one_8],
    by simp [run, step, entry, setReg, taken, length_page_allocator_mapping_resolve_direct_alias_one, fetch_page_allocator_mapping_resolve_direct_alias_one_0, fetch_page_allocator_mapping_resolve_direct_alias_one_3, fetch_page_allocator_mapping_resolve_direct_alias_one_8],
    by simp [run, step, entry, setReg, taken, length_page_allocator_mapping_resolve_direct_alias_one, fetch_page_allocator_mapping_resolve_direct_alias_one_0, fetch_page_allocator_mapping_resolve_direct_alias_one_3, fetch_page_allocator_mapping_resolve_direct_alias_one_8],
    by simp [run, step, entry, setReg, taken, length_page_allocator_mapping_resolve_direct_alias_one, fetch_page_allocator_mapping_resolve_direct_alias_one_0, fetch_page_allocator_mapping_resolve_direct_alias_one_3, fetch_page_allocator_mapping_resolve_direct_alias_one_8],
    by simp [run, step, entry, setReg, taken, length_page_allocator_mapping_resolve_direct_alias_one, fetch_page_allocator_mapping_resolve_direct_alias_one_0, fetch_page_allocator_mapping_resolve_direct_alias_one_3, fetch_page_allocator_mapping_resolve_direct_alias_one_8],
    fun i h2 h6 => by simp [run, step, entry, setReg, taken, length_page_allocator_mapping_resolve_direct_alias_one, fetch_page_allocator_mapping_resolve_direct_alias_one_0, fetch_page_allocator_mapping_resolve_direct_alias_one_3, fetch_page_allocator_mapping_resolve_direct_alias_one_8, h2, h6]⟩

/-- `paging_smp_mutations_allowed`: jmp    199b <paging_smp_reclamation_allowed> -/
def image_paging_smp_mutations_allowed : List Nat := [233, 226, 252, 255, 255]
theorem fetch_paging_smp_mutations_allowed_0 : fetch image_paging_smp_mutations_allowed 0 = some (.jmpRel32 4294966498, 5) := by decide +kernel
theorem length_paging_smp_mutations_allowed : image_paging_smp_mutations_allowed.length = 5 := by decide +kernel
theorem paging_smp_mutations_allowed_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_paging_smp_mutations_allowed 2 (entry reg zf cf mem)).exited = true ∧
    (run image_paging_smp_mutations_allowed 2 (entry reg zf cf mem)).fault = false ∧
    (run image_paging_smp_mutations_allowed 2 (entry reg zf cf mem)).pc = 4294966503 ∧
    (∀ i, (run image_paging_smp_mutations_allowed 2 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_paging_smp_mutations_allowed, fetch_paging_smp_mutations_allowed_0],
    by simp [run, step, entry, setReg, taken, length_paging_smp_mutations_allowed, fetch_paging_smp_mutations_allowed_0],
    by simp [run, step, entry, setReg, taken, length_paging_smp_mutations_allowed, fetch_paging_smp_mutations_allowed_0],
    fun i => by simp [run, step, entry, setReg, taken, length_paging_smp_mutations_allowed, fetch_paging_smp_mutations_allowed_0]⟩

/-- `paging_guard_validate_registry`: jmp    1694 <paging_guard_registry_validate_internal> -/
def image_paging_guard_validate_registry : List Nat := [233, 73, 244, 255, 255]
theorem fetch_paging_guard_validate_registry_0 : fetch image_paging_guard_validate_registry 0 = some (.jmpRel32 4294964297, 5) := by decide +kernel
theorem length_paging_guard_validate_registry : image_paging_guard_validate_registry.length = 5 := by decide +kernel
theorem paging_guard_validate_registry_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_paging_guard_validate_registry 2 (entry reg zf cf mem)).exited = true ∧
    (run image_paging_guard_validate_registry 2 (entry reg zf cf mem)).fault = false ∧
    (run image_paging_guard_validate_registry 2 (entry reg zf cf mem)).pc = 4294964302 ∧
    (∀ i, (run image_paging_guard_validate_registry 2 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_paging_guard_validate_registry, fetch_paging_guard_validate_registry_0],
    by simp [run, step, entry, setReg, taken, length_paging_guard_validate_registry, fetch_paging_guard_validate_registry_0],
    by simp [run, step, entry, setReg, taken, length_paging_guard_validate_registry, fetch_paging_guard_validate_registry_0],
    fun i => by simp [run, step, entry, setReg, taken, length_paging_guard_validate_registry, fetch_paging_guard_validate_registry_0]⟩

/-- `ext4_namespace_build_demand_metadata`: mov    esi,0x1d -/
def image_ext4_namespace_build_demand_metadata : List Nat := [190, 29, 0, 0, 0]
theorem fetch_ext4_namespace_build_demand_metadata_0 : fetch image_ext4_namespace_build_demand_metadata 0 = some (.movR32Imm 6 29, 5) := by decide +kernel
theorem length_ext4_namespace_build_demand_metadata : image_ext4_namespace_build_demand_metadata.length = 5 := by decide +kernel
theorem ext4_namespace_build_demand_metadata_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_namespace_build_demand_metadata 2 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_namespace_build_demand_metadata 2 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_namespace_build_demand_metadata 2 (entry reg zf cf mem)).pc = 5 ∧
    (run image_ext4_namespace_build_demand_metadata 2 (entry reg zf cf mem)).reg 6 = 29 ∧
    (∀ i, i ≠ 6 → (run image_ext4_namespace_build_demand_metadata 2 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_demand_metadata, fetch_ext4_namespace_build_demand_metadata_0],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_demand_metadata, fetch_ext4_namespace_build_demand_metadata_0],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_demand_metadata, fetch_ext4_namespace_build_demand_metadata_0],
    by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_demand_metadata, fetch_ext4_namespace_build_demand_metadata_0],
    fun i h6 => by simp [run, step, entry, setReg, taken, length_ext4_namespace_build_demand_metadata, fetch_ext4_namespace_build_demand_metadata_0, h6]⟩

/-- `ext4_discover_symlink_row`: mov    ecx,0x7 -/
def image_ext4_discover_symlink_row : List Nat := [185, 7, 0, 0, 0]
theorem fetch_ext4_discover_symlink_row_0 : fetch image_ext4_discover_symlink_row 0 = some (.movR32Imm 1 7, 5) := by decide +kernel
theorem length_ext4_discover_symlink_row : image_ext4_discover_symlink_row.length = 5 := by decide +kernel
theorem ext4_discover_symlink_row_transfers (reg : Nat → Nat) (zf cf : Bool) (mem : ByteMemory) :
    (run image_ext4_discover_symlink_row 2 (entry reg zf cf mem)).exited = true ∧
    (run image_ext4_discover_symlink_row 2 (entry reg zf cf mem)).fault = false ∧
    (run image_ext4_discover_symlink_row 2 (entry reg zf cf mem)).pc = 5 ∧
    (run image_ext4_discover_symlink_row 2 (entry reg zf cf mem)).reg 1 = 7 ∧
    (∀ i, i ≠ 1 → (run image_ext4_discover_symlink_row 2 (entry reg zf cf mem)).reg i = reg i) := by
  exact ⟨by simp [run, step, entry, setReg, taken, length_ext4_discover_symlink_row, fetch_ext4_discover_symlink_row_0],
    by simp [run, step, entry, setReg, taken, length_ext4_discover_symlink_row, fetch_ext4_discover_symlink_row_0],
    by simp [run, step, entry, setReg, taken, length_ext4_discover_symlink_row, fetch_ext4_discover_symlink_row_0],
    by simp [run, step, entry, setReg, taken, length_ext4_discover_symlink_row, fetch_ext4_discover_symlink_row_0],
    fun i h1 => by simp [run, step, entry, setReg, taken, length_ext4_discover_symlink_row, fetch_ext4_discover_symlink_row_0, h1]⟩

end ProjectAssembly.TailWrappers
