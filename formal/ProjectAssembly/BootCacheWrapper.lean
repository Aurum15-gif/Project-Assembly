import ProjectAssembly.BootDescriptorScan

namespace ProjectAssembly.BootCacheWrapper

open ProjectAssembly.BootRangeBytes

def listing : List (List Nat) :=
  [[0x48, 0x85, 0xff],
   [0x74, 0x1d],
   [0x48, 0xf7, 0xc7, 0x07, 0x00, 0x00, 0x00],
   [0x75, 0x14],
   [0x83, 0x3f, 0x00],
   [0x74, 0x0f],
   [0x8b, 0x07],
   [0x83, 0xe0, 0x0b],
   [0x83, 0xf8, 0x0b],
   [0x75, 0x05],
   [0xe9, 0x3f, 0x33, 0xff, 0xff],
   [0xb8, 0x09, 0x00, 0x00, 0x00],
   [0xc3]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheWrapper.hex") := by decide +kernel

theorem image_length : image.length = 40 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0

def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def relative32 (entry p next : Nat) : Nat :=
  let d := dword p
  if d < 2^31 then entry + next + d else entry + next - (2^32 - d)

theorem destination_fixture :
    [0x3dc17 + 5 + byte 4, 0x3dc17 + 14 + byte 13,
      0x3dc17 + 19 + byte 18, 0x3dc17 + 29 + byte 28,
      relative32 0x3dc17 30 34] =
    [0x3dc39, 0x3dc39, 0x3dc39, 0x3dc39, 0x30f78] := by decide +kernel

structure Linked (kernel : List Nat) (entry bad target nextHelper : Nat) : Prop where
  bytes : (kernel.drop entry).take 40 = image
  reject1 : entry + 5 + byte 4 = bad
  reject2 : entry + 14 + byte 13 = bad
  reject3 : entry + 19 + byte 18 = bad
  reject4 : entry + 29 + byte 28 = bad
  badEntry : entry + 34 = bad
  tailTarget : relative32 entry 30 34 = target
  nextEntry : entry + 40 = nextHelper

structure Operands where
  pointerMask : Nat
  zero : Nat
  mask : Nat
  required : Nat
  errorCode : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands := ⟨dword 8, byte 16, byte 23, byte 26, dword 35⟩
def specOperands : Operands := ⟨7, 0, 11, 11, 9⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Machine where
  rdi : Nat
  rsi : Nat
  rdx : Nat
  rsp : Nat
  rax : Nat
  deriving DecidableEq, Repr

/-- Both DWORD reads at [RDI] are from one stable byte snapshot. The
return word is read only on rejection. The linked wrapper has no stores.
Runtime mappings, register widths, flag semantics and stack nonwrap
are external premises. PC values here are flat-image offsets on the
tail edge and the supplied runtime return word on RET. -/
def flags (m : ByteMemory) (s : Machine) : Nat := readLE m s.rdi 4

def rejected (error : Nat) (m : ByteMemory) (s : Machine) : Nat × Machine :=
  (readLE m s.rsp 8, { s with rsp := s.rsp + 8, rax := error })

def tail (target value : Nat) (s : Machine) : Nat × Machine :=
  (target, { s with rax := value })

/-- Grouped execution of the four ordered conditional branches, the
32-bit MOV/AND/CMP, the tail JMP and the MOV EAX/RET rejection path.
No instruction in this slice modifies RDI, RSI or RDX. -/
def run (o : Operands) (target : Nat) (m : ByteMemory) (s : Machine) : Nat × Machine :=
  if s.rdi = 0 then rejected o.errorCode m s
  else if (s.rdi &&& o.pointerMask) = 0 then
    if flags m s = o.zero then rejected o.errorCode m s
    else if (flags m s &&& o.mask) = o.required then
      tail target (flags m s &&& o.mask) s
    else rejected o.errorCode m s
  else rejected o.errorCode m s

def Valid (m : ByteMemory) (s : Machine) : Prop :=
  s.rdi ≠ 0 ∧ (s.rdi &&& 7) = 0 ∧ flags m s ≠ 0 ∧ (flags m s &&& 11) = 11

instance (m : ByteMemory) (s : Machine) : Decidable (Valid m s) := by
  unfold Valid
  infer_instance

theorem run_refines (target : Nat) (m : ByteMemory) (s : Machine) :
    run specOperands target m s =
      if Valid m s then tail target 11 s else rejected 9 m s := by
  by_cases h0 : s.rdi = 0
  · simp [run, specOperands, Valid, h0]
  · by_cases h1 : (s.rdi &&& 7) = 0
    · by_cases h2 : flags m s = 0
      · simp [run, specOperands, Valid, h0, h1, h2]
      · by_cases h3 : (flags m s &&& 11) = 11
        · simp [run, specOperands, Valid, h0, h1, h2, h3]
        · simp [run, specOperands, Valid, h0, h1, h2, h3]
    · simp [run, specOperands, Valid, h0, h1]

theorem accepted_tail (target : Nat) (m : ByteMemory) (s : Machine)
    (h : Valid m s) :
    run specOperands target m s = (target, { s with rax := 11 }) := by
  rw [run_refines, ite_eq_left h] <;> rfl

theorem rejected_return (target : Nat) (m : ByteMemory) (s : Machine)
    (h : ¬ Valid m s) :
    run specOperands target m s =
      (readLE m s.rsp 8, { s with rsp := s.rsp + 8, rax := 9 }) := by
  rw [run_refines, ite_eq_right h] <;> rfl

def linkedRun (kernel : List Nat) (entry : Nat) (m : ByteMemory)
    (s : Machine) : Option (Nat × Machine) :=
  if (kernel.drop entry).take 40 = image then
    some (run decodedOperands (relative32 entry 30 34) m s)
  else none

theorem linked_refines {kernel : List Nat} {entry bad target nextHelper : Nat}
    (linked : Linked kernel entry bad target nextHelper) (m : ByteMemory) (s : Machine) :
    linkedRun kernel entry m s =
      some (if Valid m s then tail target 11 s else rejected 9 m s) := by
  rw [linkedRun, ite_eq_left linked.bytes, operands_match, linked.tailTarget, run_refines]

/-- The tail transfer preserves the original argument registers and stack
pointer, so a subsequent proof can refine the cache-policy callee without
inventing a new call frame. This is not a proof of the callee's WB result. -/
theorem tail_arguments (target : Nat) (m : ByteMemory) (s : Machine)
    (h : Valid m s) :
    let out := (run specOperands target m s).2
    out.rdi = s.rdi ∧ out.rsi = s.rsi ∧ out.rdx = s.rdx ∧ out.rsp = s.rsp := by
  rw [accepted_tail target m s h]
  exact ⟨rfl, rfl, rfl, rfl⟩

end ProjectAssembly.BootCacheWrapper
