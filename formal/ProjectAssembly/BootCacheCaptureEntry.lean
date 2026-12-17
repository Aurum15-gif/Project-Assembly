import ProjectAssembly.BootSection
import ProjectAssembly.BootRangeByteStack

namespace ProjectAssembly.BootCacheCaptureEntry

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootRangeStack

/-- The first linked instructions of cache_policy_capture save all six
callee-saved registers, reserve 144 local bytes, and bind the five ABI
arguments used by the capture routine. -/
def listing : List (List Nat) :=
  [[0x53],
   [0x55],
   [0x41, 0x54],
   [0x41, 0x55],
   [0x41, 0x56],
   [0x41, 0x57],
   [0x48, 0x81, 0xec, 0x90, 0x00, 0x00, 0x00],
   [0x49, 0x89, 0xfc],
   [0x49, 0x89, 0xf5],
   [0x48, 0x89, 0xd3],
   [0x48, 0x89, 0xcd],
   [0x45, 0x89, 0xc7]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheCaptureEntry.hex") := by decide +kernel

theorem image_length : image.length = 32 := by decide +kernel

structure Inputs where
  rsp : Nat
  regs : SavedRegisters
  rdi : Nat
  rsi : Nat
  rdx : Nat
  rcx : Nat
  r8 : Nat

structure State where
  rsp : Nat
  rbx : Nat
  rbp : Nat
  r12 : Nat
  r13 : Nat
  r14 : Nat
  r15 : Nat
  mem : ByteMemory

/-- Six PUSH instructions consume 48 bytes; SUB RSP,144 reserves the
remaining local frame without writing to it. -/
def stack (i : Inputs) : Nat := i.rsp - 192

/-- The MOVs bind CPU_INFO, PAGING_INFO, CACHE_POLICY_INFO, range storage
and the DWORD capacity to R12, R13, RBX, RBP and R15D respectively. -/
def run (m : ByteMemory) (i : Inputs) : State :=
  ⟨stack i, i.rdx, i.rcx, i.rdi, i.rsi, i.regs.r14,
    i.r8 % (2 ^ 32), saveBytes m i.rsp i.regs⟩

structure Linked (kernel : List Nat) (entry : Nat) : Prop where
  bytes : (kernel.drop entry).take 32 = image

def linkedRun (kernel : List Nat) (entry : Nat) (m : ByteMemory)
    (i : Inputs) : Option State :=
  if (kernel.drop entry).take 32 = image then some (run m i) else none

theorem linked_prologue_refines {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (m : ByteMemory) (i : Inputs) :
    linkedRun kernel entry m i = some (run m i) := by
  simp [linkedRun, linked.bytes]

set_option maxRecDepth 2048 in
theorem stack_geometry (m : ByteMemory) (i : Inputs)
    (room : 192 ≤ i.rsp) :
    (run m i).rsp = i.rsp - 192 ∧ (run m i).rsp + 192 = i.rsp :=
  ⟨rfl, Nat.sub_add_cancel room⟩

set_option maxRecDepth 2048 in
theorem stack_alignment (m : ByteMemory) (i : Inputs)
    (room : 192 ≤ i.rsp) (abi : i.rsp % 16 = 8) :
    (run m i).rsp % 16 = 8 := by
  change (i.rsp - 192) % 16 = 8
  omega

theorem argument_registers (m : ByteMemory) (i : Inputs) :
    (run m i).rbx = i.rdx ∧
    (run m i).rbp = i.rcx ∧
    (run m i).r12 = i.rdi ∧
    (run m i).r13 = i.rsi ∧
    (run m i).r14 = i.regs.r14 ∧
    (run m i).r15 = i.r8 % (2 ^ 32) :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- The six PUSH stores have the exact byte-level QWORD view described by
the shared stack model. The reserved 144-byte local area is unwritten.
Physical stack mapping and the ABI's register-width premise remain external. -/
theorem saved_word_view (m : ByteMemory) (i : Inputs)
    (room : 192 ≤ i.rsp) (abi : i.rsp % 16 = 8)
    (width : SavedWidth i.regs) :
    ∀ a, a % 8 = 0 →
      wordView (run m i).mem a = saveWords (wordView m) i.rsp i.regs a := by
  intro a aligned
  have h := saveBytes_view m i.rsp i.regs (by omega) (by omega) width a aligned
  simpa [run] using h

end ProjectAssembly.BootCacheCaptureEntry
