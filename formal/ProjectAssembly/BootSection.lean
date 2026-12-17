import ProjectAssembly.Ext4ValidatorCaller

namespace ProjectAssembly.BootSection

open ProjectAssembly.Ext4
open ProjectAssembly.Ext4.Validator

/-- Exact instruction windows from the flat linked kernel: CMP/JBE, AND,
ADD/JC, AND, CMP/JBE; and the data/BSS call setup ending in near CALL. -/
def roundListing : List (List Nat) :=
  [[0x4d, 0x39, 0xe5], [0x76, 0x78],
   [0x49, 0x81, 0xe4, 0x00, 0xf0, 0xff, 0xff],
   [0x49, 0x81, 0xc5, 0xff, 0x0f, 0x00, 0x00], [0x72, 0x6f],
   [0x49, 0x81, 0xe5, 0x00, 0xf0, 0xff, 0xff],
   [0x4d, 0x39, 0xe5], [0x76, 0x5c]]

def dataListing : List (List Nat) :=
  [[0x48, 0x8d, 0x35, 0xa2, 0x24, 0x01, 0x00],
   [0x48, 0x8d, 0x15, 0xab, 0x2c, 0x23, 0x00],
   [0x48, 0x89, 0xdf], [0xb9, 0x05, 0x00, 0x00, 0x00],
   [0x41, 0xb8, 0x54, 0x41, 0x44, 0x4b], [0xe8, 0x51, 0xf2, 0xff, 0xff]]

def roundImage := roundListing.flatten
def dataImage := dataListing.flatten

def hexChar (n : Nat) : Char :=
  Char.ofNat (if n < 10 then n + 48 else n + 87)

def renderLine (line : List Nat) : List Char :=
  (line.flatMap fun b => [hexChar (b / 16), hexChar (b % 16)]) ++ ['\n']

theorem certificate_matches :
    String.ofList ((roundListing ++ dataListing).flatMap renderLine) =
      (include_str "BootSection.hex") := by decide +kernel

theorem window_lengths : roundImage.length = 33 ∧ dataImage.length = 33 := by
  decide +kernel

/-- Offsets and RIP-relative destinations checked by the post-link verifier. -/
structure Linked (kernel : List Nat) (sectionEntry planEntry dataOffset memoryEnd : Nat) : Prop where
  roundBytes : (kernel.drop (sectionEntry + 0x26)).take 33 = roundImage
  dataBytes : (kernel.drop (planEntry + 0x7cb)).take 33 = dataImage
  dataAddress : planEntry + 0x7cb + 7 + 0x124a2 = dataOffset
  endAddress : planEntry + 0x7cb + 14 + 0x232cab = memoryEnd
  callTarget : sectionEntry + 0xdaf = planEntry + 0x7cb + 33

/-- Natural-number semantics of AND r64,-4096 on an unsigned 64-bit
operand: clear its low 12 bits. Arithmetic uses a separate carry guard. -/
def pageFloor (n : Nat) : Nat := 4096 * (n / 4096)

theorem floor_le (n : Nat) : pageFloor n ≤ n := by
  unfold pageFloor
  omega

theorem ceil_ge (n : Nat) : n ≤ pageFloor (n + 4095) := by
  unfold pageFloor
  omega

theorem floor_aligned (n : Nat) : pageFloor n % 4096 = 0 := by
  unfold pageFloor
  omega

inductive RoundResult where
  | invalid
  | overflow
  | ready (first limit : Nat)
  deriving DecidableEq, Repr

/-- Starting at sectionEntry+0x26, R12/R13 already contain the two bounds.
Invalid exits to +0xa3, carry to +0xaa, ready falls through at +0x47.
This slice does not execute the prologue, error handlers, or later calls. -/
def executeRound (first last : Nat) : RoundResult :=
  if last ≤ first then .invalid
  else if word64Modulus ≤ last + 4095 then .overflow
  else
    let lo := pageFloor first
    let hi := pageFloor (last + 4095)
    if hi ≤ lo then .invalid else .ready lo hi

def linkedRound (kernel : List Nat) (entry first last : Nat) : Option RoundResult :=
  if (kernel.drop (entry + 0x26)).take 33 = roundImage then
    some (executeRound first last)
  else none

theorem executeRound_valid (first last : Nat) (ordered : first < last)
    (noCarry : last + 4095 < word64Modulus) :
    executeRound first last = .ready (pageFloor first) (pageFloor (last + 4095)) := by
  have hLo := floor_le first
  have hHi := ceil_ge last
  have hRounded : pageFloor first < pageFloor (last + 4095) := by omega
  unfold executeRound
  rw [ite_eq_right (by omega : ¬ last ≤ first)]
  rw [ite_eq_right (by omega : ¬ word64Modulus ≤ last + 4095)]
  exact ite_eq_right (by omega : ¬ pageFloor (last + 4095) ≤ pageFloor first)

theorem linkedRound_invalid {kernel : List Nat} {sectionEntry planEntry dataOffset memoryEnd : Nat}
    (linked : Linked kernel sectionEntry planEntry dataOffset memoryEnd)
    (first last : Nat) (bad : last ≤ first) :
    linkedRound kernel sectionEntry first last = some .invalid := by
  simp [linkedRound, linked.roundBytes, executeRound, bad]

theorem linkedRound_overflow {kernel : List Nat} {sectionEntry planEntry dataOffset memoryEnd : Nat}
    (linked : Linked kernel sectionEntry planEntry dataOffset memoryEnd)
    (first last : Nat) (ordered : first < last)
    (carry : word64Modulus ≤ last + 4095) :
    linkedRound kernel sectionEntry first last = some .overflow := by
  have h : ¬ last ≤ first := by omega
  simp [linkedRound, linked.roundBytes, executeRound, h, carry]

structure DataArgs where
  first : Nat
  last : Nat
  target : Nat
  flags : Nat
  owner : Nat
  deriving DecidableEq, Repr

/-- RIP-relative LEAs, MOV immediates, and relative CALL target in the
data-section setup. Addresses are modeled in the nonwrapping image. -/
def executeDataCall (imageBase planEntry : Nat) : DataArgs :=
  let pc := imageBase + planEntry + 0x7cb
  ⟨pc + 7 + 0x124a2, pc + 14 + 0x232cab, pc + 33 - 0xdaf, 5, 0x4b444154⟩

def linkedDataCall (kernel : List Nat) (imageBase planEntry : Nat) : Option DataArgs :=
  if (kernel.drop (planEntry + 0x7cb)).take 33 = dataImage then
    some (executeDataCall imageBase planEntry)
  else none

theorem linkedDataCall_refines {kernel : List Nat}
    {sectionEntry planEntry dataOffset memoryEnd : Nat}
    (linked : Linked kernel sectionEntry planEntry dataOffset memoryEnd)
    (imageBase : Nat) :
    linkedDataCall kernel imageBase planEntry =
      some ⟨imageBase + dataOffset, imageBase + memoryEnd,
        imageBase + sectionEntry, 5, 0x4b444154⟩ := by
  have hData := linked.dataAddress
  have hEnd := linked.endAddress
  have hTarget := linked.callTarget
  have h1 : imageBase + planEntry + 0x7cb + 7 + 0x124a2 = imageBase + dataOffset := by omega
  have h2 : imageBase + planEntry + 0x7cb + 14 + 0x232cab = imageBase + memoryEnd := by omega
  have h3 : imageBase + planEntry + 0x7cb + 33 - 0xdaf = imageBase + sectionEntry := by omega
  simp [linkedDataCall, linked.dataBytes, executeDataCall, h1, h2, h3]

/-- The actual linked call's requested data range covers the whole ext4
scratch page after rounding. A plan request is NOT an installed mapping. -/
theorem linkedDataScratchCoverage {kernel : List Nat}
    {sectionEntry planEntry dataOffset : Nat}
    (layout : KernelScratchLayout)
    (linked : Linked kernel sectionEntry planEntry dataOffset layout.memoryEndOffset)
    (dataBeforeBss : dataOffset ≤ layout.bssStartOffset)
    (noCarry : layout.imageBase + layout.memoryEndOffset + 4095 < word64Modulus) :
    ∃ lo hi, linkedDataCall kernel layout.imageBase planEntry =
      some ⟨layout.imageBase + dataOffset, layout.imageBase + layout.memoryEndOffset,
        layout.imageBase + sectionEntry, 5, 0x4b444154⟩ ∧
      linkedRound kernel sectionEntry (layout.imageBase + dataOffset)
        (layout.imageBase + layout.memoryEndOffset) = some (.ready lo hi) ∧
      lo % 4096 = 0 ∧ hi % 4096 = 0 ∧
      lo ≤ layout.scratchAddress ∧ layout.scratchAddress + 4096 ≤ hi := by
  let first := layout.imageBase + dataOffset
  let last := layout.imageBase + layout.memoryEndOffset
  have hBefore := layout.bssStart_le_scratch
  have hPage := scratchAddress_page_in_image layout
  have hFirst : first ≤ layout.scratchAddress := by
    unfold first KernelScratchLayout.scratchAddress
    omega
  have hLast : layout.scratchAddress + 4096 ≤ last := hPage
  have hOrder : first < last := by omega
  have hExec := executeRound_valid first last hOrder noCarry
  have hLinked : linkedRound kernel sectionEntry first last =
      some (.ready (pageFloor first) (pageFloor (last + 4095))) := by
    simp [linkedRound, linked.roundBytes, hExec]
  refine ⟨pageFloor first, pageFloor (last + 4095),
    linkedDataCall_refines linked layout.imageBase, hLinked,
    floor_aligned _, floor_aligned _, ?_, ?_⟩
  · exact Nat.le_trans (floor_le first) hFirst
  · exact Nat.le_trans hLast (ceil_ge last)

end ProjectAssembly.BootSection
