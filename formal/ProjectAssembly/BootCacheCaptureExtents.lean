import ProjectAssembly.BootSection
import ProjectAssembly.BootRangeBytes
import ProjectAssembly.BootRangeStack
import ProjectAssembly.BootCachePat

namespace ProjectAssembly.BootCacheCaptureExtents

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootCachePat (signedTarget)

def word64Modulus : Nat := 2 ^ 64

theorem word64Modulus_eq : word64Modulus = 18446744073709551616 := by decide

def little32 (n : Nat) : List Nat :=
  [n % 256, (n / 256) % 256, (n / 65536) % 256, (n / 16777216) % 256]

inductive Op where
  | movStackR12
  | movRaxR12
  | addRax64
  | jbOverflow
  | movStack8Rax
  | movStack16R13
  | movRaxR13
  | movStack24Rax
  | movStack32Rbx
  | movRaxRbx
  | addRax152
  | movStack40Rax
  | movStack48Rbp
  | movRaxR15
  | imulRax24
  | addRaxRbp
  | movStack56Rax
  | movRaxStack0
  | movRaxStack16
  | movRaxStack32
  | movRaxStack48
  | cmpRaxStack8
  | cmpRaxStack24
  | cmpRaxStack40
  | cmpRaxStack56
  | jaeLocal (target : Nat)
  | jmpInput
  deriving DecidableEq, Repr

def Op.encode (pc : Nat) : Op → List Nat
  | .movStackR12 => [0x4c, 0x89, 0x24, 0x24]
  | .movRaxR12 => [0x4c, 0x89, 0xe0]
  | .addRax64 => [0x48, 0x83, 0xc0, 0x40]
  | .jbOverflow => [0x0f, 0x82, 0, 0, 0, 0]
  | .movStack8Rax => [0x48, 0x89, 0x44, 0x24, 0x08]
  | .movStack16R13 => [0x4c, 0x89, 0x6c, 0x24, 0x10]
  | .movRaxR13 => [0x4c, 0x89, 0xe8]
  | .movStack24Rax => [0x48, 0x89, 0x44, 0x24, 0x18]
  | .movStack32Rbx => [0x48, 0x89, 0x5c, 0x24, 0x20]
  | .movRaxRbx => [0x48, 0x89, 0xd8]
  | .addRax152 => [0x48, 0x05] ++ little32 152
  | .movStack40Rax => [0x48, 0x89, 0x44, 0x24, 0x28]
  | .movStack48Rbp => [0x48, 0x89, 0x6c, 0x24, 0x30]
  | .movRaxR15 => [0x4c, 0x89, 0xf8]
  | .imulRax24 => [0x48, 0x6b, 0xc0, 0x18]
  | .addRaxRbp => [0x48, 0x01, 0xe8]
  | .movStack56Rax => [0x48, 0x89, 0x44, 0x24, 0x38]
  | .movRaxStack0 => [0x48, 0x8b, 0x04, 0x24]
  | .movRaxStack16 => [0x48, 0x8b, 0x44, 0x24, 0x10]
  | .movRaxStack32 => [0x48, 0x8b, 0x44, 0x24, 0x20]
  | .movRaxStack48 => [0x48, 0x8b, 0x44, 0x24, 0x30]
  | .cmpRaxStack8 => [0x48, 0x3b, 0x44, 0x24, 0x08]
  | .cmpRaxStack24 => [0x48, 0x3b, 0x44, 0x24, 0x18]
  | .cmpRaxStack40 => [0x48, 0x3b, 0x44, 0x24, 0x28]
  | .cmpRaxStack56 => [0x48, 0x3b, 0x44, 0x24, 0x38]
  | .jaeLocal target => [0x73, (target + 256 - (pc + 2)) % 256]
  | .jmpInput => [0xe9, 0, 0, 0, 0]

structure Line where
  pc : Nat
  op : Op
  deriving DecidableEq, Repr

def Line.bytes (line : Line) : List Nat := line.op.encode line.pc
def Line.after (line : Line) : Nat := line.pc + line.bytes.length

def Line.branchValid (line : Line) : Bool :=
  match line.op with
  | .jaeLocal target =>
      decide (signedTarget (line.pc + 2) ((line.bytes[1]?).getD 0) 256 = target)
  | .jbOverflow | .jmpInput => true
  | _ => true

def listing : List Line :=
[
  ⟨0, .movStackR12⟩,
  ⟨4, .movRaxR12⟩,
  ⟨7, .addRax64⟩,
  ⟨11, .jbOverflow⟩,
  ⟨17, .movStack8Rax⟩,
  ⟨22, .movStack16R13⟩,
  ⟨27, .movRaxR13⟩,
  ⟨30, .addRax64⟩,
  ⟨34, .jbOverflow⟩,
  ⟨40, .movStack24Rax⟩,
  ⟨45, .movStack32Rbx⟩,
  ⟨50, .movRaxRbx⟩,
  ⟨53, .addRax152⟩,
  ⟨59, .jbOverflow⟩,
  ⟨65, .movStack40Rax⟩,
  ⟨70, .movStack48Rbp⟩,
  ⟨75, .movRaxR15⟩,
  ⟨78, .imulRax24⟩,
  ⟨82, .addRaxRbp⟩,
  ⟨85, .jbOverflow⟩,
  ⟨91, .movStack56Rax⟩,
  ⟨96, .movRaxStack0⟩,
  ⟨100, .cmpRaxStack24⟩,
  ⟨105, .jaeLocal 124⟩,
  ⟨107, .movRaxStack16⟩,
  ⟨112, .cmpRaxStack8⟩,
  ⟨117, .jaeLocal 124⟩,
  ⟨119, .jmpInput⟩,
  ⟨124, .movRaxStack0⟩,
  ⟨128, .cmpRaxStack40⟩,
  ⟨133, .jaeLocal 152⟩,
  ⟨135, .movRaxStack32⟩,
  ⟨140, .cmpRaxStack8⟩,
  ⟨145, .jaeLocal 152⟩,
  ⟨147, .jmpInput⟩,
  ⟨152, .movRaxStack0⟩,
  ⟨156, .cmpRaxStack56⟩,
  ⟨161, .jaeLocal 180⟩,
  ⟨163, .movRaxStack48⟩,
  ⟨168, .cmpRaxStack8⟩,
  ⟨173, .jaeLocal 180⟩,
  ⟨175, .jmpInput⟩,
  ⟨180, .movRaxStack16⟩,
  ⟨185, .cmpRaxStack40⟩,
  ⟨190, .jaeLocal 209⟩,
  ⟨192, .movRaxStack32⟩,
  ⟨197, .cmpRaxStack24⟩,
  ⟨202, .jaeLocal 209⟩,
  ⟨204, .jmpInput⟩,
  ⟨209, .movRaxStack16⟩,
  ⟨214, .cmpRaxStack56⟩,
  ⟨219, .jaeLocal 238⟩,
  ⟨221, .movRaxStack48⟩,
  ⟨226, .cmpRaxStack24⟩,
  ⟨231, .jaeLocal 238⟩,
  ⟨233, .jmpInput⟩,
  ⟨238, .movRaxStack32⟩,
  ⟨243, .cmpRaxStack56⟩,
  ⟨248, .jaeLocal 267⟩,
  ⟨250, .movRaxStack48⟩,
  ⟨255, .cmpRaxStack40⟩,
  ⟨260, .jaeLocal 267⟩,
  ⟨262, .jmpInput⟩
]

def imageLines : List (List Nat) := listing.map Line.bytes
def image : List Nat := imageLines.flatten

theorem certificate_matches :
    String.ofList (imageLines.flatMap BootSection.renderLine) =
      (include_str "BootCacheCaptureExtents.hex") := by decide +kernel

theorem image_length : image.length = 267 := by decide +kernel

def contiguous (expected : Nat) : List Line → Bool
  | [] => decide (expected = 267)
  | line :: rest =>
      decide (line.pc = expected) && contiguous line.after rest

theorem layout_checked :
    listing.length = 63 ∧ contiguous 0 listing = true ∧
      listing.all Line.branchValid = true := by decide +kernel

def fetch (pc : Nat) : Option Line :=
  listing.find? (fun line => decide (line.pc = pc))

structure Layout where
  inputError : Nat
  overflowError : Nat
  ready : Nat
  deriving DecidableEq, Repr

def specLayout : Layout := ⟨0x59d, 0x58f, 267⟩

def window (kernel : List Nat) (entry : Nat) : List Nat :=
  (kernel.drop (entry + 151)).take 267

def byte (raw : List Nat) (p : Nat) : Nat := (raw[p]?).getD 0

def dword (raw : List Nat) (p : Nat) : Nat :=
  byte raw p + 256 * byte raw (p + 1) +
    65536 * byte raw (p + 2) + 16777216 * byte raw (p + 3)

def displacementPositions : List Nat :=
  [13, 36, 61, 87, 120, 148, 176, 205, 234, 263]

def destinations (raw : List Nat) (start : Nat) : List Nat :=
  displacementPositions.map fun p =>
    signedTarget (start + p + 4) (dword raw p) (2 ^ 32)

def expectedTargets (l : Layout) (start : Nat) : List Nat :=
  [start + l.overflowError, start + l.overflowError,
   start + l.overflowError, start + l.overflowError,
   start + l.inputError, start + l.inputError, start + l.inputError,
   start + l.inputError, start + l.inputError, start + l.inputError]

def normalized (raw : List Nat) : List Nat :=
  (List.range 267).map fun i =>
    if displacementPositions.any (fun p => decide (p ≤ i ∧ i < p + 4))
    then 0 else byte raw i

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  size : (window kernel entry).length = 267
  bytes : normalized (window kernel entry) = image
  targets : destinations (window kernel entry) (entry + 151) = expectedTargets l (entry + 151)
  ready : l.ready = 267

theorem linked_image {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) :
    normalized (window kernel entry) = image := linked.bytes

theorem linked_targets {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) :
    destinations (window kernel entry) (entry + 151) =
      expectedTargets l (entry + 151) := linked.targets

/-- QWORD-addressed view of the stack and local scratch memory. -/
structure Machine where
  rsp : Nat
  rbx : Nat
  rbp : Nat
  r12 : Nat
  r13 : Nat
  r15 : Nat
  rax : Nat
  mem : WordMemory
  carry : Bool
  zero : Bool
 
def writeQWord (m : WordMemory) (address value : Nat) : WordMemory :=
  fun a => if a = address then value else m a

/-- Single-field updates keep the instruction interpreter's register and flag
transitions explicit without relying on multi-field update syntax. -/
def updateRaxFlags (s : Machine) (rax : Nat) (carry zero : Bool) : Machine :=
  let s := { s with rax := rax }
  let s := { s with carry := carry }
  { s with zero := zero }

def updateRaxCarry (s : Machine) (rax : Nat) (carry : Bool) : Machine :=
  let s := { s with rax := rax }
  { s with carry := carry }

def updateFlags (s : Machine) (carry zero : Bool) : Machine :=
  let s := { s with carry := carry }
  { s with zero := zero }

def executeScalar (op : Op) (s : Machine) : Option Machine :=
  match op with
  | .movStackR12 =>
      some { s with mem := writeQWord s.mem s.rsp s.r12 }
  | .movRaxR12 => some { s with rax := s.r12 }
  | .addRax64 =>
      let total := s.rax + 64
      let result := total % word64Modulus
      some (updateRaxFlags s result (decide (word64Modulus ≤ total))
        (decide (result = 0)))
  | .movStack8Rax =>
      some { s with mem := writeQWord s.mem (s.rsp + 8) s.rax }
  | .movStack16R13 =>
      some { s with mem := writeQWord s.mem (s.rsp + 16) s.r13 }
  | .movRaxR13 => some { s with rax := s.r13 }
  | .movStack24Rax =>
      some { s with mem := writeQWord s.mem (s.rsp + 24) s.rax }
  | .movStack32Rbx =>
      some { s with mem := writeQWord s.mem (s.rsp + 32) s.rbx }
  | .movRaxRbx => some { s with rax := s.rbx }
  | .addRax152 =>
      let total := s.rax + 152
      let result := total % word64Modulus
      some (updateRaxFlags s result (decide (word64Modulus ≤ total))
        (decide (result = 0)))
  | .movStack40Rax =>
      some { s with mem := writeQWord s.mem (s.rsp + 40) s.rax }
  | .movStack48Rbp =>
      some { s with mem := writeQWord s.mem (s.rsp + 48) s.rbp }
  | .movRaxR15 => some { s with rax := s.r15 }
  | .imulRax24 =>
      let product := s.rax * 24
      some (updateRaxCarry s (product % word64Modulus)
        (decide (2 ^ 63 ≤ product)))
  | .addRaxRbp =>
      let total := s.rax + s.rbp
      let result := total % word64Modulus
      some (updateRaxFlags s result (decide (word64Modulus ≤ total))
        (decide (result = 0)))
  | .movStack56Rax =>
      some { s with mem := writeQWord s.mem (s.rsp + 56) s.rax }
  | .movRaxStack0 => some { s with rax := s.mem s.rsp }
  | .movRaxStack16 => some { s with rax := s.mem (s.rsp + 16) }
  | .movRaxStack32 => some { s with rax := s.mem (s.rsp + 32) }
  | .movRaxStack48 => some { s with rax := s.mem (s.rsp + 48) }
  | .cmpRaxStack8 =>
      let other := s.mem (s.rsp + 8)
      some (updateFlags s (decide (s.rax < other)) (decide (s.rax = other)))
  | .cmpRaxStack24 =>
      let other := s.mem (s.rsp + 24)
      some (updateFlags s (decide (s.rax < other)) (decide (s.rax = other)))
  | .cmpRaxStack40 =>
      let other := s.mem (s.rsp + 40)
      some (updateFlags s (decide (s.rax < other)) (decide (s.rax = other)))
  | .cmpRaxStack56 =>
      let other := s.mem (s.rsp + 56)
      some (updateFlags s (decide (s.rax < other)) (decide (s.rax = other)))
  | .jbOverflow | .jaeLocal _ | .jmpInput => none

def executeAt (l : Layout) (pc : Nat) (state : Machine) :
    Option (Nat × Machine) :=
  match fetch pc with
  | none => none
  | some line =>
      match line.op with
      | .jbOverflow =>
          some (if state.carry then l.overflowError else line.after, state)
      | .jaeLocal target =>
          some (if state.carry then line.after else target, state)
      | .jmpInput => some (l.inputError, state)
      | op =>
          (executeScalar op state).map fun next => (line.after, next)

/-- Execute one bounded instruction phase, stopping at its continuation or
one of the linked rejection labels. Unsupported/missing instructions fail closed. -/
def runUntilBoundary (l : Layout) (boundary fuel pc : Nat) (state : Machine) :
    Option (Nat × Machine) :=
  if pc = boundary ∨ pc = l.inputError ∨ pc = l.overflowError then
    some (pc, state)
  else
    match fuel with
    | 0 => none
    | fuel + 1 =>
        match executeAt l pc state with
        | none => none
        | some (next, nextState) =>
            runUntilBoundary l boundary fuel next nextState

def cpuExtentExecution (s : Machine) :=
  runUntilBoundary specLayout 22 5 0 s

def pagingExtentExecution (s : Machine) :=
  runUntilBoundary specLayout 45 5 22 s

def infoExtentExecution (s : Machine) :=
  runUntilBoundary specLayout 70 5 45 s

def rangesExtentExecution (s : Machine) :=
  runUntilBoundary specLayout 96 6 70 s

theorem cpuExtentExecution_pc (s : Machine) :
    (cpuExtentExecution s).map Prod.fst =
      some (if word64Modulus ≤ s.r12 + 64 then specLayout.overflowError else 22) := by
  by_cases h : word64Modulus ≤ s.r12 + 64
  · rw [word64Modulus_eq] at h
    have h' : 18446744073709551552 ≤ s.r12 := by omega
    simp [cpuExtentExecution, runUntilBoundary, executeAt, fetch, listing,
      executeScalar, updateRaxFlags, h', specLayout, Line.after, Line.bytes,
      Op.encode, word64Modulus]
  · rw [word64Modulus_eq] at h
    have h' : ¬ 18446744073709551552 ≤ s.r12 := by omega
    simp [cpuExtentExecution, runUntilBoundary, executeAt, fetch, listing,
      executeScalar, updateRaxFlags, h', specLayout, Line.after, Line.bytes,
      Op.encode, word64Modulus]

theorem pagingExtentExecution_pc (s : Machine) :
    (pagingExtentExecution s).map Prod.fst =
      some (if word64Modulus ≤ s.r13 + 64 then specLayout.overflowError else 45) := by
  by_cases h : word64Modulus ≤ s.r13 + 64
  · rw [word64Modulus_eq] at h
    have h' : 18446744073709551552 ≤ s.r13 := by omega
    simp [pagingExtentExecution, runUntilBoundary, executeAt, fetch, listing,
      executeScalar, updateRaxFlags, h', specLayout, Line.after, Line.bytes,
      Op.encode, word64Modulus]
  · rw [word64Modulus_eq] at h
    have h' : ¬ 18446744073709551552 ≤ s.r13 := by omega
    simp [pagingExtentExecution, runUntilBoundary, executeAt, fetch, listing,
      executeScalar, updateRaxFlags, h', specLayout, Line.after, Line.bytes,
      Op.encode, word64Modulus]

theorem infoExtentExecution_pc (s : Machine) :
    (infoExtentExecution s).map Prod.fst =
      some (if word64Modulus ≤ s.rbx + 152 then specLayout.overflowError else 70) := by
  by_cases h : word64Modulus ≤ s.rbx + 152
  · rw [word64Modulus_eq] at h
    have h' : 18446744073709551464 ≤ s.rbx := by omega
    simp [infoExtentExecution, runUntilBoundary, executeAt, fetch, listing,
      executeScalar, updateRaxFlags, h', specLayout, Line.after, Line.bytes,
      Op.encode, little32, word64Modulus]
  · rw [word64Modulus_eq] at h
    have h' : ¬ 18446744073709551464 ≤ s.rbx := by omega
    simp [infoExtentExecution, runUntilBoundary, executeAt, fetch, listing,
      executeScalar, updateRaxFlags, h', specLayout, Line.after, Line.bytes,
      Op.encode, little32, word64Modulus]

theorem rangeProduct_fits (s : Machine) (capacity : s.r15 ≤ 32) :
    s.r15 * 24 < word64Modulus := by
  have hproduct : s.r15 * 24 ≤ 768 := by omega
  have hmodulus : 768 < word64Modulus := by decide
  omega

theorem rangeProduct_signedFits (s : Machine) (capacity : s.r15 ≤ 32) :
    s.r15 * 24 < 2 ^ 63 := by
  have hproduct : s.r15 * 24 ≤ 768 := by omega
  have hmodulus : 768 < 2 ^ 63 := by decide
  omega

theorem rangesExtentExecution_pc (s : Machine) (capacity : s.r15 ≤ 32) :
    (rangesExtentExecution s).map Prod.fst =
      some (if word64Modulus ≤ s.rbp + s.r15 * 24 then specLayout.overflowError else 96) := by
  have productBound : s.r15 * 24 < 18446744073709551616 := by
    have bound := rangeProduct_fits s capacity
    rw [word64Modulus_eq] at bound
    exact bound
  have productMod :
      s.r15 * 24 % 18446744073709551616 = s.r15 * 24 :=
    Nat.mod_eq_of_lt productBound
  have noSignedOverflow : ¬ 9223372036854775808 ≤ s.r15 * 24 := by
    have bound := rangeProduct_signedFits s capacity
    omega
  by_cases h : 18446744073709551616 ≤ s.rbp + s.r15 * 24
  · have h' :
        18446744073709551616 ≤
          s.r15 * 24 % 18446744073709551616 + s.rbp := by
      rw [productMod]
      omega
    simp [rangesExtentExecution, runUntilBoundary, executeAt, fetch, listing,
      executeScalar, updateRaxFlags, updateRaxCarry, h, h', noSignedOverflow,
      specLayout, Line.after, Line.bytes, Op.encode, word64Modulus]
  · have h' :
        ¬ 18446744073709551616 ≤
          s.r15 * 24 % 18446744073709551616 + s.rbp := by
      rw [productMod]
      omega
    simp [rangesExtentExecution, runUntilBoundary, executeAt, fetch, listing,
      executeScalar, updateRaxFlags, updateRaxCarry, h, h', noSignedOverflow,
      specLayout, Line.after, Line.bytes, Op.encode, word64Modulus]

theorem cpuExtentExecution_words (s : Machine)
    (noOverflow : s.r12 + 64 < word64Modulus) :
    (cpuExtentExecution s).map (fun result =>
      (result.2.mem s.rsp, result.2.mem (s.rsp + 8))) =
      some (s.r12, s.r12 + 64) := by
  rw [word64Modulus_eq] at noOverflow
  have noOverflow' : s.r12 + 64 < 18446744073709551616 := noOverflow
  have hnot' : ¬ 18446744073709551552 ≤ s.r12 := by omega
  simp [cpuExtentExecution, runUntilBoundary, executeAt, fetch, listing,
    executeScalar, updateRaxFlags, noOverflow', hnot', writeQWord,
    specLayout, Line.after, Line.bytes, Op.encode, word64Modulus]

theorem pagingExtentExecution_words (s : Machine)
    (noOverflow : s.r13 + 64 < word64Modulus) :
    (pagingExtentExecution s).map (fun result =>
      (result.2.mem (s.rsp + 16), result.2.mem (s.rsp + 24))) =
      some (s.r13, s.r13 + 64) := by
  rw [word64Modulus_eq] at noOverflow
  have noOverflow' : s.r13 + 64 < 18446744073709551616 := noOverflow
  have hnot' : ¬ 18446744073709551552 ≤ s.r13 := by omega
  simp [pagingExtentExecution, runUntilBoundary, executeAt, fetch, listing,
    executeScalar, updateRaxFlags, noOverflow', hnot', writeQWord,
    specLayout, Line.after, Line.bytes, Op.encode, word64Modulus]

theorem infoExtentExecution_words (s : Machine)
    (noOverflow : s.rbx + 152 < word64Modulus) :
    (infoExtentExecution s).map (fun result =>
      (result.2.mem (s.rsp + 32), result.2.mem (s.rsp + 40))) =
      some (s.rbx, s.rbx + 152) := by
  rw [word64Modulus_eq] at noOverflow
  have hnot' : ¬ 18446744073709551464 ≤ s.rbx := by omega
  simp [infoExtentExecution, runUntilBoundary, executeAt, fetch, listing,
    executeScalar, updateRaxFlags, hnot', writeQWord,
    specLayout, Line.after, Line.bytes, Op.encode, little32, word64Modulus] <;>
      assumption

theorem rangesExtentExecution_words (s : Machine)
    (capacity : s.r15 ≤ 32)
    (noOverflow : s.rbp + s.r15 * 24 < word64Modulus) :
    (rangesExtentExecution s).map (fun result =>
      (result.2.mem (s.rsp + 48), result.2.mem (s.rsp + 56))) =
      some (s.rbp, s.rbp + s.r15 * 24) := by
  rw [word64Modulus_eq] at noOverflow
  have productBound : s.r15 * 24 < 18446744073709551616 := by
    have bound := rangeProduct_fits s capacity
    rw [word64Modulus_eq] at bound
    exact bound
  have productMod :
      s.r15 * 24 % 18446744073709551616 = s.r15 * 24 :=
    Nat.mod_eq_of_lt productBound
  have sumBound : s.r15 * 24 + s.rbp < 18446744073709551616 := by omega
  have hnotBranch :
      ¬ 18446744073709551616 ≤
        s.r15 * 24 % 18446744073709551616 + s.rbp := by
    rw [productMod]
    omega
  have noSignedOverflow : ¬ 9223372036854775808 ≤ s.r15 * 24 := by
    have bound := rangeProduct_signedFits s capacity
    omega
  have endpoint :
      (s.r15 * 24 % 18446744073709551616 + s.rbp) %
        18446744073709551616 = s.rbp + s.r15 * 24 := by
    rw [productMod, Nat.mod_eq_of_lt sumBound]
    omega
  simp [rangesExtentExecution, runUntilBoundary, executeAt, fetch, listing,
    executeScalar, updateRaxFlags, updateRaxCarry, hnotBranch,
    noSignedOverflow, writeQWord, specLayout, Line.after, Line.bytes,
    Op.encode, word64Modulus] <;> first | exact endpoint | omega

def cpuPagingDisjointExecution (s : Machine) :=
  runUntilBoundary specLayout 124 7 96 s

def cpuInfoDisjointExecution (s : Machine) :=
  runUntilBoundary specLayout 152 7 124 s

def cpuRangesDisjointExecution (s : Machine) :=
  runUntilBoundary specLayout 180 7 152 s

def pagingInfoDisjointExecution (s : Machine) :=
  runUntilBoundary specLayout 209 7 180 s

def pagingRangesDisjointExecution (s : Machine) :=
  runUntilBoundary specLayout 238 7 209 s

def infoRangesDisjointExecution (s : Machine) :=
  runUntilBoundary specLayout 267 7 238 s

theorem cpuPagingDisjointExecution_pc (s : Machine) :
    (cpuPagingDisjointExecution s).map Prod.fst =
      some (if s.mem s.rsp < s.mem (s.rsp + 24) ∧
          s.mem (s.rsp + 16) < s.mem (s.rsp + 8)
        then specLayout.inputError else 124) := by
  by_cases h1 : s.mem s.rsp < s.mem (s.rsp + 24)
  · by_cases h2 : s.mem (s.rsp + 16) < s.mem (s.rsp + 8) <;>
      simp [cpuPagingDisjointExecution, runUntilBoundary, executeAt, fetch,
        listing, executeScalar, updateFlags, h1, h2, specLayout, Line.after, Line.bytes, Op.encode]
  · simp [cpuPagingDisjointExecution, runUntilBoundary, executeAt, fetch,
      listing, executeScalar, updateFlags, h1, specLayout, Line.after, Line.bytes, Op.encode]

theorem cpuInfoDisjointExecution_pc (s : Machine) :
    (cpuInfoDisjointExecution s).map Prod.fst =
      some (if s.mem s.rsp < s.mem (s.rsp + 40) ∧
          s.mem (s.rsp + 32) < s.mem (s.rsp + 8)
        then specLayout.inputError else 152) := by
  by_cases h1 : s.mem s.rsp < s.mem (s.rsp + 40)
  · by_cases h2 : s.mem (s.rsp + 32) < s.mem (s.rsp + 8) <;>
      simp [cpuInfoDisjointExecution, runUntilBoundary, executeAt, fetch,
        listing, executeScalar, updateFlags, h1, h2, specLayout, Line.after, Line.bytes, Op.encode]
  · simp [cpuInfoDisjointExecution, runUntilBoundary, executeAt, fetch,
      listing, executeScalar, updateFlags, h1, specLayout, Line.after, Line.bytes, Op.encode]

theorem cpuRangesDisjointExecution_pc (s : Machine) :
    (cpuRangesDisjointExecution s).map Prod.fst =
      some (if s.mem s.rsp < s.mem (s.rsp + 56) ∧
          s.mem (s.rsp + 48) < s.mem (s.rsp + 8)
        then specLayout.inputError else 180) := by
  by_cases h1 : s.mem s.rsp < s.mem (s.rsp + 56)
  · by_cases h2 : s.mem (s.rsp + 48) < s.mem (s.rsp + 8) <;>
      simp [cpuRangesDisjointExecution, runUntilBoundary, executeAt, fetch,
        listing, executeScalar, updateFlags, h1, h2, specLayout, Line.after, Line.bytes, Op.encode]
  · simp [cpuRangesDisjointExecution, runUntilBoundary, executeAt, fetch,
      listing, executeScalar, updateFlags, h1, specLayout, Line.after, Line.bytes, Op.encode]

theorem pagingInfoDisjointExecution_pc (s : Machine) :
    (pagingInfoDisjointExecution s).map Prod.fst =
      some (if s.mem (s.rsp + 16) < s.mem (s.rsp + 40) ∧
          s.mem (s.rsp + 32) < s.mem (s.rsp + 24)
        then specLayout.inputError else 209) := by
  by_cases h1 : s.mem (s.rsp + 16) < s.mem (s.rsp + 40)
  · by_cases h2 : s.mem (s.rsp + 32) < s.mem (s.rsp + 24) <;>
      simp [pagingInfoDisjointExecution, runUntilBoundary, executeAt, fetch,
        listing, executeScalar, updateFlags, h1, h2, specLayout, Line.after, Line.bytes, Op.encode]
  · simp [pagingInfoDisjointExecution, runUntilBoundary, executeAt, fetch,
      listing, executeScalar, updateFlags, h1, specLayout, Line.after, Line.bytes, Op.encode]

theorem pagingRangesDisjointExecution_pc (s : Machine) :
    (pagingRangesDisjointExecution s).map Prod.fst =
      some (if s.mem (s.rsp + 16) < s.mem (s.rsp + 56) ∧
          s.mem (s.rsp + 48) < s.mem (s.rsp + 24)
        then specLayout.inputError else 238) := by
  by_cases h1 : s.mem (s.rsp + 16) < s.mem (s.rsp + 56)
  · by_cases h2 : s.mem (s.rsp + 48) < s.mem (s.rsp + 24) <;>
      simp [pagingRangesDisjointExecution, runUntilBoundary, executeAt, fetch,
        listing, executeScalar, updateFlags, h1, h2, specLayout, Line.after, Line.bytes, Op.encode]
  · simp [pagingRangesDisjointExecution, runUntilBoundary, executeAt, fetch,
      listing, executeScalar, updateFlags, h1, specLayout, Line.after, Line.bytes, Op.encode]

theorem infoRangesDisjointExecution_pc (s : Machine) :
    (infoRangesDisjointExecution s).map Prod.fst =
      some (if s.mem (s.rsp + 32) < s.mem (s.rsp + 56) ∧
          s.mem (s.rsp + 48) < s.mem (s.rsp + 40)
        then specLayout.inputError else 267) := by
  by_cases h1 : s.mem (s.rsp + 32) < s.mem (s.rsp + 56)
  · by_cases h2 : s.mem (s.rsp + 48) < s.mem (s.rsp + 40) <;>
      simp [infoRangesDisjointExecution, runUntilBoundary, executeAt, fetch,
        listing, executeScalar, updateFlags, h1, h2, specLayout, Line.after, Line.bytes, Op.encode]
  · simp [infoRangesDisjointExecution, runUntilBoundary, executeAt, fetch,
      listing, executeScalar, updateFlags, h1, specLayout, Line.after, Line.bytes, Op.encode]

/-- Every instruction in this slice is tied to the linked kernel bytes;
the ten rel32 destinations are separately bound to the linker symbols. -/
theorem linked_execution_slice {kernel : List Nat} {entry : Nat}
    {l : Layout} (linked : Linked kernel entry l) :
    normalized (window kernel entry) = image ∧
    destinations (window kernel entry) (entry + 151) =
      expectedTargets l (entry + 151) := ⟨linked.bytes, linked.targets⟩

end ProjectAssembly.BootCacheCaptureExtents
