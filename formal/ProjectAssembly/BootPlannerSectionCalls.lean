import ProjectAssembly.BootPlannerOutputInit

namespace ProjectAssembly.BootPlannerSectionCalls

open ProjectAssembly.Ext4

def listing : List (List Nat) :=
  [[0xc7, 0x05, 0xff, 0x2c, 0x23, 0x00, 0x01, 0x00, 0x00, 0x00],
   [0x48, 0x8d, 0x35, 0x38, 0x15, 0xfc, 0xff],
   [0x48, 0x8d, 0x15, 0x51, 0x15, 0xfc, 0xff],
   [0x48, 0x89, 0xdf],
   [0xb9, 0x04, 0x00, 0x00, 0x00],
   [0x41, 0xb8, 0x52, 0x44, 0x48, 0x4b],
   [0xe8, 0xe7, 0xf2, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xd2, 0x04, 0x00, 0x00],
   [0xc7, 0x05, 0xcc, 0x2c, 0x23, 0x00, 0x02, 0x00, 0x00, 0x00],
   [0x48, 0x8d, 0x35, 0x05, 0x25, 0xfc, 0xff],
   [0x48, 0x8d, 0x15, 0x82, 0x99, 0x00, 0x00],
   [0x48, 0x89, 0xdf],
   [0x31, 0xc9],
   [0x41, 0xb8, 0x58, 0x45, 0x54, 0x4b],
   [0xe8, 0xb7, 0xf2, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0xa2, 0x04, 0x00, 0x00],
   [0xc7, 0x05, 0x9c, 0x2c, 0x23, 0x00, 0x03, 0x00, 0x00, 0x00],
   [0x48, 0x8d, 0x35, 0xd5, 0xa4, 0x00, 0x00],
   [0x48, 0x8d, 0x15, 0xdf, 0x17, 0x01, 0x00],
   [0x48, 0x89, 0xdf],
   [0xb9, 0x04, 0x00, 0x00, 0x00],
   [0x41, 0xb8, 0x44, 0x4f, 0x52, 0x4b],
   [0xe8, 0x84, 0xf2, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x6f, 0x04, 0x00, 0x00],
   [0xc7, 0x05, 0x69, 0x2c, 0x23, 0x00, 0x04, 0x00, 0x00, 0x00],
   [0x48, 0x8d, 0x35, 0xa2, 0x24, 0x01, 0x00],
   [0x48, 0x8d, 0x15, 0xab, 0x2c, 0x23, 0x00],
   [0x48, 0x89, 0xdf],
   [0xb9, 0x05, 0x00, 0x00, 0x00],
   [0x41, 0xb8, 0x54, 0x41, 0x44, 0x4b],
   [0xe8, 0x51, 0xf2, 0xff, 0xff],
   [0x85, 0xc0],
   [0x0f, 0x85, 0x3c, 0x04, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerSectionCalls.hex") := by decide +kernel

theorem image_length : image.length = 201 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x72b

def byte (offset : Nat) : Nat := (image[offset]?).getD 0

def dword (offset : Nat) : Nat :=
  byte offset + 256 * byte (offset + 1) + 65536 * byte (offset + 2) +
    16777216 * byte (offset + 3)

/-- Decode the signed displacement of the linked image, under the
nonwrapping flat-image offset premise. -/
def relative (planner displacement next : Nat) : Nat :=
  let d := dword displacement
  let pc := start planner + next
  if d < 2^31 then pc + d else pc - (2^32 - d)

structure Request where
  stage : Nat
  first : Nat
  limit : Nat
  target : Nat
  flags : Nat
  owner : Nat
  context : Nat
  deriving DecidableEq, Repr

def decodeOne (planner offset callOffset : Nat) : Request :=
  ⟨dword (offset + 6),
    relative planner (offset + 13) (offset + 17),
    relative planner (offset + 20) (offset + 24),
    relative planner (offset + callOffset + 1) (offset + callOffset + 5),
    if callOffset = 35 then 0 else dword (offset + 28),
    dword (offset + callOffset - 4), 0⟩

def decoded (planner : Nat) : List Request :=
  [decodeOne planner 0 38, decodeOne planner 51 35,
   decodeOne planner 99 38, decodeOne planner 150 38]

def stageTargets (planner : Nat) : List Nat :=
  [relative planner 2 10, relative planner 53 61,
   relative planner 101 109, relative planner 152 160]

def rejectionTargets (planner : Nat) : List Nat :=
  [relative planner 47 51, relative planner 95 99,
   relative planner 146 150, relative planner 197 201]

structure Layout where
  headerFirst : Nat
  headerLimit : Nat
  textFirst : Nat
  textLimit : Nat
  rodataFirst : Nat
  rodataLimit : Nat
  dataFirst : Nat
  memoryLimit : Nat
  helper : Nat
  stageAddress : Nat
  reject : Nat

def header (l : Layout) : Request :=
  ⟨1, l.headerFirst, l.headerLimit, l.helper, 4, 0x4b484452, 0⟩
def text (l : Layout) : Request :=
  ⟨2, l.textFirst, l.textLimit, l.helper, 0, 0x4b544558, 0⟩
def rodata (l : Layout) : Request :=
  ⟨3, l.rodataFirst, l.rodataLimit, l.helper, 4, 0x4b524f44, 0⟩
def data (l : Layout) : Request :=
  ⟨4, l.dataFirst, l.memoryLimit, l.helper, 5, 0x4b444154, 0⟩

def expected (l : Layout) : List Request :=
  [header l, text l, rodata l, data l]

/-- The concrete displacement decoder is checked in the kernel against
the instruction certificate, not just against a list of assumed calls. -/
theorem decoded_fixture :
    decoded 0x3e38c =
      [⟨1, 0, 0x20, 0x3ddc9, 4, 0x4b484452, 0⟩,
       ⟨2, 0x1000, 0x48484, 0x3ddc9, 0, 0x4b544558, 0⟩,
       ⟨3, 0x49000, 0x50311, 0x3ddc9, 4, 0x4b524f44, 0⟩,
       ⟨4, 0x51000, 0x271810, 0x3ddc9, 5, 0x4b444154, 0⟩] ∧
    stageTargets 0x3e38c = List.replicate 4 0x2717c0 ∧
    rejectionTargets 0x3e38c = List.replicate 4 0x3efbc := by
  decide +kernel

/-- Byte equality and all linker symbol bindings checked by the
post-link verifier. Physical relocation and callable helper behavior
are external premises, not conclusions of this structure. -/
structure Linked (kernel : List Nat) (planner : Nat) (layout : Layout) : Prop where
  bytes : (kernel.drop (start planner)).take 201 = image
  requests : decoded planner = expected layout
  stages : stageTargets planner = List.replicate 4 layout.stageAddress
  rejects : rejectionTargets planner = List.replicate 4 layout.reject

def relocate (base ctx : Nat) (q : Request) : Request :=
  { q with first := base + q.first, limit := base + q.limit,
           target := base + q.target, context := ctx }

inductive Outcome (S : Type) where
  | continued (stage : Nat) (state : S)
  | rejected (stage status : Nat) (state : S)

/-- Each callback receives the stage just written to the diagnostic
global and the five ABI operands. Its returned EAX is a DWORD; TEST/JNZ
terminates at the first nonzero result, with no further calls. -/
def execute {S : Type} (call : S → Request → Fin (2^32) × S) :
    List Request → Nat → S → Outcome S
  | [], previous, s => .continued previous s
  | q :: rest, _, s =>
    let result := call s q
    if result.1.val = 0 then execute call rest q.stage result.2
    else .rejected q.stage result.1.val result.2

theorem execute_clear {S : Type} (call : S → Request → Fin (2^32) × S)
    (q : Request) (rest : List Request) (previous : Nat) (s : S)
    (h : (call s q).1.val = 0) :
    execute call (q :: rest) previous s = execute call rest q.stage (call s q).2 := by
  simp [execute, h]

theorem execute_reject {S : Type} (call : S → Request → Fin (2^32) × S)
    (q : Request) (rest : List Request) (previous : Nat) (s : S)
    (h : (call s q).1.val ≠ 0) :
    execute call (q :: rest) previous s = .rejected q.stage (call s q).1.val (call s q).2 := by
  simp [execute, h]

def linkedRun {S : Type} (kernel : List Nat) (planner base ctx previous : Nat)
    (call : S → Request → Fin (2^32) × S) (s : S) : Option (Outcome S) :=
  if (kernel.drop (start planner)).take 201 = image then
    some (execute call ((decoded planner).map (relocate base ctx)) previous s)
  else none

theorem linked_refines {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (base ctx previous : Nat)
    (call : S → Request → Fin (2^32) × S) (s : S) :
    linkedRun kernel planner base ctx previous call s =
      some (execute call ((expected layout).map (relocate base ctx)) previous s) := by
  simp [linkedRun, linked.bytes, linked.requests]

/-- The actual ordered four-call result, including intermediate callback
state and the diagnostic stage of the first error. -/
def fourResult {S : Type} (layout : Layout) (base ctx : Nat)
    (call : S → Request → Fin (2^32) × S) (s : S) : Outcome S :=
  let r1 := call s (relocate base ctx (header layout))
  if r1.1.val = 0 then
    let r2 := call r1.2 (relocate base ctx (text layout))
    if r2.1.val = 0 then
      let r3 := call r2.2 (relocate base ctx (rodata layout))
      if r3.1.val = 0 then
        let r4 := call r3.2 (relocate base ctx (data layout))
        if r4.1.val = 0 then .continued 4 r4.2 else .rejected 4 r4.1.val r4.2
      else .rejected 3 r3.1.val r3.2
    else .rejected 2 r2.1.val r2.2
  else .rejected 1 r1.1.val r1.2

theorem linked_four {S : Type} {kernel : List Nat} {planner : Nat} {layout : Layout}
    (linked : Linked kernel planner layout) (base ctx previous : Nat)
    (call : S → Request → Fin (2^32) × S) (s : S) :
    linkedRun kernel planner base ctx previous call s =
      some (fourResult layout base ctx call s) := by
  rw [linked_refines linked base ctx previous call s]
  rfl

end ProjectAssembly.BootPlannerSectionCalls
