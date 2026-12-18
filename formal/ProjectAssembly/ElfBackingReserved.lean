import ProjectAssembly.BootRangeByteStack

namespace ProjectAssembly.ElfBackingReserved

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack

/-- CMP dword [RDI + 28], 0. No REX.W prefix. -/
def listing : List (List Nat) := [[0x83, 0x7F, 0x1C, 0x00]]
def image : List Nat := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfBackingReserved.hex") := by
  decide +kernel

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 4 = image

/-- Decode the register, displacement and operand width used at the
backing-segment check. Other encodings have no semantics here. -/
def reservedZF (bytes : List Nat) (mem : ByteMemory) (rdi : Nat) : Option Bool :=
  match bytes with
  | [0x83, 0x7F, disp, 0x00] =>
    if disp < 128 then some (decide (readLE mem (rdi + disp) 4 = 0)) else none
  | _ => none

theorem linked_zf {kernel : List Nat} {off : Nat} (linked : Linked kernel off)
    (mem : ByteMemory) (base : Nat) :
    reservedZF ((kernel.drop off).take 4) mem base =
      some (decide (readLE mem (base + 28) 4 = 0)) := by
  rw [linked.bytes]
  rfl

theorem linked_reserved_value {kernel : List Nat} {off : Nat}
    (linked : Linked kernel off) (mem : ByteMemory) (base value : Nat)
    (fits : value < 256 ^ 4)
    (stored : ∀ i, i < 4 → mem (base + 28 + i) = digit value i) :
    reservedZF ((kernel.drop off).take 4) mem base = some (decide (value = 0)) := by
  rw [linked_zf linked, readLE_of_digits mem (base + 28) 4 value fits stored]

theorem linked_reserved_rejects_nonzero {kernel : List Nat} {off : Nat}
    (linked : Linked kernel off) (mem : ByteMemory) (base value : Nat)
    (fits : value < 256 ^ 4) (nonzero : value ≠ 0)
    (stored : ∀ i, i < 4 → mem (base + 28 + i) = digit value i) :
    reservedZF ((kernel.drop off).take 4) mem base = some false := by
  rw [linked_reserved_value linked mem base value fits stored]
  simp [nonzero]

theorem linked_reserved_accepts_zero {kernel : List Nat} {off : Nat}
    (linked : Linked kernel off) (mem : ByteMemory) (base : Nat)
    (zero : ∀ i, i < 4 → mem (base + 28 + i) = 0) :
    reservedZF ((kernel.drop off).take 4) mem base = some true := by
  have stored : ∀ i, i < 4 → mem (base + 28 + i) = digit 0 i := by
    intro i hi
    simp [zero i hi, digit]
  exact linked_reserved_value linked mem base 0 (by decide) stored

theorem linked_next_descriptor_independent {kernel : List Nat} {off : Nat}
    (linked : Linked kernel off) (before after : ByteMemory) (base : Nat)
    (same : ∀ a, base + 28 ≤ a → a < base + 32 → after a = before a) :
    reservedZF ((kernel.drop off).take 4) after base =
      reservedZF ((kernel.drop off).take 4) before base := by
  rw [linked_zf linked, linked_zf linked,
    readLE_congr before after 4 (base + 28) (fun a lo hi => same a lo (by omega))]

theorem linked_next_physical_base_write {kernel : List Nat} {off : Nat}
    (linked : Linked kernel off) (mem : ByteMemory) (base physical : Nat) :
    reservedZF ((kernel.drop off).take 4) (writeLE mem (base + 32) 8 physical) base =
      reservedZF ((kernel.drop off).take 4) mem base := by
  apply linked_next_descriptor_independent linked
  intro a _ hi
  exact writeLE_outside mem (base + 32) 8 physical a (Or.inl hi)

/-- A little-endian read splits at any byte boundary. -/
theorem readLE_split (m : ByteMemory) (a w1 w2 : Nat) :
    readLE m a (w1 + w2) = readLE m a w1 + 256 ^ w1 * readLE m (a + w1) w2 := by
  induction w1 generalizing a with
  | zero => simp [readLE]
  | succ n ih =>
    have hw : n + 1 + w2 = (n + w2) + 1 := by omega
    have ha : a + 1 + n = a + (n + 1) := by omega
    rw [hw, readLE, readLE, ih (a + 1), ha, Nat.pow_succ]
    generalize 256 ^ n = P
    rw [Nat.mul_add, Nat.mul_comm P 256, Nat.mul_assoc, Nat.add_assoc]

/-- The obsolete qword test mixes the next descriptor's first four bytes
into the high half. This identity holds for every byte memory. -/
theorem widened_read_decomposition (mem : ByteMemory) (base : Nat) :
    readLE mem (base + 28) 8 =
      readLE mem (base + 28) 4 + 4294967296 * readLE mem (base + 32) 4 := by
  have h := readLE_split mem (base + 28) 4 4
  have e : base + 28 + 4 = base + 32 := by omega
  rw [e] at h
  exact h

theorem widened_read_false_rejection (mem : ByteMemory) (base : Nat)
    (valid : readLE mem (base + 28) 4 = 0)
    (nextNonzero : readLE mem (base + 32) 4 ≠ 0) :
    readLE mem (base + 28) 8 ≠ 0 := by
  rw [widened_read_decomposition, valid]
  omega

/-- JNE rel32, then the separate XOR EAX,EAX / ADD RSP,8 / RET block.
The artifact verifier resolves the positive rel32 from the actual image. -/
def failureListing : List (List Nat) :=
  [[0x0F, 0x85], [0x31, 0xC0, 0x48, 0x83, 0xC4, 0x08, 0xC3]]

theorem failure_certificate_matches :
    String.ofList (failureListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfBackingFailure.hex") := by
  decide +kernel

def kernelByte (kernel : List Nat) (address : Nat) : Nat :=
  kernel[address]?.getD 0

def branchTarget (kernel : List Nat) (off : Nat) : Nat :=
  off + 10 + readLE (kernelByte kernel) (off + 6) 4

structure LinkedCheck (kernel : List Nat) (off failure : Nat) : Prop extends
    Linked kernel off where
  jne : (kernel.drop (off + 4)).take 2 = [0x0F, 0x85]
  forward : readLE (kernelByte kernel) (off + 6) 4 < 2147483648
  destination : branchTarget kernel off = failure
  separate : off + 10 < failure
  epilogue : (kernel.drop failure).take 7 = [0x31, 0xC0, 0x48, 0x83, 0xC4, 0x08, 0xC3]

def nextOffset (kernel : List Nat) (off : Nat) (mem : ByteMemory) (base : Nat) :
    Option Nat :=
  if (kernel.drop (off + 4)).take 2 = [0x0F, 0x85] ∧
      readLE (kernelByte kernel) (off + 6) 4 < 2147483648 then
    match reservedZF ((kernel.drop off).take 4) mem base with
    | some true => some (off + 10)
    | some false => some (branchTarget kernel off)
    | none => none
  else none

theorem linked_branch_value {kernel : List Nat} {off failure : Nat}
    (linked : LinkedCheck kernel off failure) (mem : ByteMemory) (base value : Nat)
    (fits : value < 256 ^ 4)
    (stored : ∀ i, i < 4 → mem (base + 28 + i) = digit value i) :
    nextOffset kernel off mem base =
      some (if value = 0 then off + 10 else failure) := by
  have zf := linked_reserved_value linked.toLinked mem base value fits stored
  by_cases h : value = 0
  · subst value
    simp [nextOffset, linked.jne, linked.forward, zf]
  · simp [nextOffset, linked.jne, linked.forward, zf, h, linked.destination]

theorem linked_failure_iff {kernel : List Nat} {off failure : Nat}
    (linked : LinkedCheck kernel off failure) (mem : ByteMemory) (base value : Nat)
    (fits : value < 256 ^ 4)
    (stored : ∀ i, i < 4 → mem (base + 28 + i) = digit value i) :
    nextOffset kernel off mem base = some failure ↔ value ≠ 0 := by
  rw [linked_branch_value linked mem base value fits stored]
  have distinct := Nat.ne_of_lt linked.separate
  by_cases h : value = 0
  · simp [h, distinct]
  · simp [h]

structure ReturnState where
  rax : Nat
  rsp : Nat
  rip : Nat

def executeFailure (bytes : List Nat) (stack : ByteMemory) (rsp : Nat) :
    Option ReturnState :=
  if bytes = [0x31, 0xC0, 0x48, 0x83, 0xC4, 0x08, 0xC3] then
    some ⟨0, rsp + 16, readLE stack (rsp + 8) 8⟩
  else none

/-- Local resolver entry pushed the return address and reserved one more
slot. The epilogue discards that slot before RET reads the caller PC. -/
theorem linked_failure_returns_zero {kernel : List Nat} {off failure : Nat}
    (linked : LinkedCheck kernel off failure) (mem stack : ByteMemory)
    (base value rsp pc : Nat) (fits : value < 256 ^ 4) (bad : value ≠ 0)
    (stored : ∀ i, i < 4 → mem (base + 28 + i) = digit value i)
    (pcFits : pc < 256 ^ 8)
    (saved : ∀ i, i < 8 → stack (rsp + 8 + i) = digit pc i) :
    (nextOffset kernel off mem base).bind (fun ip =>
      executeFailure ((kernel.drop ip).take 7) stack rsp) =
        some ⟨0, rsp + 16, pc⟩ := by
  have jumps := (linked_failure_iff linked mem base value fits stored).mpr bad
  have ret := readLE_of_digits stack (rsp + 8) 8 pc pcFits saved
  simp [jumps, executeFailure, linked.epilogue, ret]

end ProjectAssembly.ElfBackingReserved
