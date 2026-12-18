import ProjectAssembly.BootRangeByteStack

namespace ProjectAssembly.LinuxTaskIdentity

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack

/-- Read-only initial identity record for the sole bootstrap task:
PID/TID 1, PPID 0, process group 1 and session 1. -/
def identityRecordListing : List (List Nat) :=
  [[0x01, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00]]

def identityRecordImage : List Nat := identityRecordListing.flatten

theorem record_certificate_matches :
    String.ofList (identityRecordListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "LinuxTaskIdentityRecord.hex") := by
  decide +kernel

theorem record_length : identityRecordImage.length = 20 := by
  decide +kernel

/-- NASM encoding of LEA RDI,[RIP+disp32]. The post-link verifier checks
that the signed displacement resolves to kernel_user_init_task_identity. -/
def identityBaseListing : List (List Nat) :=
  [[0x48, 0x8D, 0x3D, 0x00, 0x00, 0x00, 0x00]]

def identityBaseImage : List Nat := identityBaseListing.flatten

theorem base_certificate_matches :
    String.ofList (identityBaseListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "LinuxTaskIdentityBase.hex") := by
  decide +kernel

theorem base_window_length : identityBaseImage.length = 7 := by
  decide +kernel

/-- NASM encoding of MOV EAX,[RDI+RSI], the common DWORD identity-field read. -/
def identityReadListing : List (List Nat) := [[0x8B, 0x04, 0x37]]

def identityReadImage : List Nat := identityReadListing.flatten

theorem read_certificate_matches :
    String.ofList (identityReadListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "LinuxTaskIdentityRead.hex") := by
  decide +kernel

theorem read_window_length : identityReadImage.length = 3 := by
  decide +kernel

structure LinkedIdentityRecord (kernel : List Nat) (recordOffset : Nat) : Prop where
  recordBytes : (kernel.drop recordOffset).take 20 = identityRecordImage

structure LinkedIdentityReadInstruction (kernel : List Nat) (readOffset : Nat) : Prop where
  readBytes : (kernel.drop readOffset).take 3 = identityReadImage

structure LinkedIdentityBaseInstruction (kernel : List Nat) (baseOffset : Nat) : Prop where
  opcode : (kernel.drop baseOffset).take 3 = [0x48, 0x8D, 0x3D]

theorem linked_identity_record_matches {kernel : List Nat} {recordOffset : Nat}
    (linked : LinkedIdentityRecord kernel recordOffset) :
    (kernel.drop recordOffset).take 20 = identityRecordImage :=
  linked.recordBytes

theorem linked_identity_read_instruction_matches {kernel : List Nat} {readOffset : Nat}
    (linked : LinkedIdentityReadInstruction kernel readOffset) :
    (kernel.drop readOffset).take 3 = identityReadImage :=
  linked.readBytes

theorem linked_identity_base_opcode_matches {kernel : List Nat} {baseOffset : Nat}
    (linked : LinkedIdentityBaseInstruction kernel baseOffset) :
    (kernel.drop baseOffset).take 3 = identityBaseImage.take 3 := by
  simpa [identityBaseImage, identityBaseListing] using linked.opcode

/-- Byte premises for the five DWORD fields. The post-link verifier binds the
actual record symbol to the certificate above; this structure exposes the
memory premise used by the little-endian read theorem. -/
structure LinkedIdentityMemory (memory : ByteMemory) (base : Nat) : Prop where
  pidBytes : ∀ i, i < 4 → memory (base + i) = digit 1 i
  tidBytes : ∀ i, i < 4 → memory (base + 4 + i) = digit 1 i
  ppidBytes : ∀ i, i < 4 → memory (base + 8 + i) = digit 0 i
  pgidBytes : ∀ i, i < 4 → memory (base + 12 + i) = digit 1 i
  sidBytes : ∀ i, i < 4 → memory (base + 16 + i) = digit 1 i

def readIdentityField (memory : ByteMemory) (base offset : Nat) : Nat :=
  readLE memory (base + offset) 4

theorem getpid_reads_one (memory : ByteMemory) (base : Nat)
    (linked : LinkedIdentityMemory memory base) :
    readIdentityField memory base 0 = 1 := by
  unfold readIdentityField
  simpa using readLE_of_digits memory base 4 1 (by decide) linked.pidBytes

theorem gettid_reads_one (memory : ByteMemory) (base : Nat)
    (linked : LinkedIdentityMemory memory base) :
    readIdentityField memory base 4 = 1 := by
  unfold readIdentityField
  exact readLE_of_digits memory (base + 4) 4 1 (by decide) linked.tidBytes

theorem getppid_reads_zero (memory : ByteMemory) (base : Nat)
    (linked : LinkedIdentityMemory memory base) :
    readIdentityField memory base 8 = 0 := by
  unfold readIdentityField
  exact readLE_of_digits memory (base + 8) 4 0 (by decide) linked.ppidBytes

theorem getpgrp_reads_one (memory : ByteMemory) (base : Nat)
    (linked : LinkedIdentityMemory memory base) :
    readIdentityField memory base 12 = 1 := by
  unfold readIdentityField
  exact readLE_of_digits memory (base + 12) 4 1 (by decide) linked.pgidBytes

theorem getpgid_current_reads_one (memory : ByteMemory) (base : Nat)
    (linked : LinkedIdentityMemory memory base) :
    readIdentityField memory base 12 = 1 :=
  getpgrp_reads_one memory base linked

theorem getsid_current_reads_one (memory : ByteMemory) (base : Nat)
    (linked : LinkedIdentityMemory memory base) :
    readIdentityField memory base 16 = 1 := by
  unfold readIdentityField
  exact readLE_of_digits memory (base + 16) 4 1 (by decide) linked.sidBytes


/-- The loader preserves the linked record at the address used by the reader.
No field values are assumed here. -/
def RecordMapped (kernel : List Nat) (recordOffset : Nat)
    (memory : ByteMemory) (base : Nat) : Prop :=
  ∀ i, i < 20 → memory (base + i) =
    ((kernel.drop recordOffset).take 20)[i]?.getD 0

theorem memory_of_linked_record {kernel : List Nat} {recordOffset base : Nat}
    {memory : ByteMemory} (linked : LinkedIdentityRecord kernel recordOffset)
    (mapped : RecordMapped kernel recordOffset memory base) :
    LinkedIdentityMemory memory base := by
  unfold RecordMapped at mapped
  rw [linked.recordBytes] at mapped
  constructor
  all_goals
    intro i hi
    have cases4 : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
    rcases cases4 with h | h | h | h <;> subst i
  all_goals
    try rw [Nat.add_assoc]
    rw [mapped] <;> decide +kernel

/-- All five DWORD results follow from one linked window and its mapping. -/
theorem linked_identity_fields {kernel : List Nat} {recordOffset base : Nat}
    {memory : ByteMemory} (linked : LinkedIdentityRecord kernel recordOffset)
    (mapped : RecordMapped kernel recordOffset memory base) :
    readIdentityField memory base 0 = 1 ∧
    readIdentityField memory base 4 = 1 ∧
    readIdentityField memory base 8 = 0 ∧
    readIdentityField memory base 12 = 1 ∧
    readIdentityField memory base 16 = 1 := by
  have fields := memory_of_linked_record linked mapped
  exact ⟨getpid_reads_one memory base fields, gettid_reads_one memory base fields,
    getppid_reads_zero memory base fields, getpgrp_reads_one memory base fields,
    getsid_current_reads_one memory base fields⟩

end ProjectAssembly.LinuxTaskIdentity
