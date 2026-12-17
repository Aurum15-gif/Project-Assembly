import ProjectAssembly.BootCacheOverlapResolve

namespace ProjectAssembly.BootCacheBoundaryUpdate

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootCacheVariableSelection (State)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x4c, 0x3b, 0x14, 0x24],
   [0x73, 0x10],
   [0x4c, 0x89, 0x14, 0x24],
   [0xeb, 0x0a],
   [0x48, 0x3b, 0x1c, 0x24],
   [0x73, 0x04],
   [0x48, 0x89, 0x1c, 0x24],
   [0x41, 0xff, 0xc0],
   [0xe9, 0x62, 0xff, 0xff, 0xff],
   [0x48, 0x8b, 0x14, 0x24],
   [0x49, 0x89, 0x16],
   [0x44, 0x89, 0xf8],
   [0xeb, 0x05],
   [0xb8, 0xff, 0xff, 0xff, 0xff]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheBoundaryUpdate.hex") := by decide +kernel

theorem image_length : image.length = 47 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 455

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 6) (byte 5) 256,
    signedTarget (p + 12) (byte 11) 256,
    signedTarget (p + 18) (byte 17) 256,
    signedTarget (p + 30) (dword 26) (2^32),
    signedTarget (p + 42) (byte 41) 256]

structure Layout where
  loopEntry : Nat
  ret : Nat

def expectedTargets (entry : Nat) (l : Layout) : List Nat :=
  let p := start entry
  [p + 22, p + 22, p + 22, l.loopEntry, l.ret]

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 47 = image
  targetsMatch : destinations entry = expectedTargets entry l
  retEntry : start entry + 47 = l.ret

theorem destination_fixture :
    destinations 0x3083e = expectedTargets 0x3083e ⟨0x30985, 0x30a34⟩ := by decide +kernel

def errorCode : Nat := dword 43

theorem error_code : errorCode = 0xffffffff := by decide +kernel

def nextBoundary (s : State) : Nat := readLE s.frame.mem s.frame.rsp 8

/-- Both update entries perform the identical unsigned comparison
and optional QWORD store, with their distinct source register.
The branch at NEXT itself performs neither store. -/
def minimumStore (s : State) (candidate : Nat) : ByteMemory :=
  if candidate < nextBoundary s then writeLE s.frame.mem s.frame.rsp 8 candidate
  else s.frame.mem

theorem minimum_exact (s : State) (candidate : Nat) (width : candidate < 2^64) :
    readLE (minimumStore s candidate) s.frame.rsp 8 =
      min candidate (nextBoundary s) := by
  by_cases h : candidate < nextBoundary s
  · rw [minimumStore, ite_eq_left h, Nat.min_eq_left (Nat.le_of_lt h)]
    exact readLE_writeLE _ _ _ _ width
  · rw [minimumStore, ite_eq_right h, Nat.min_eq_right (Nat.le_of_not_gt h)]
    rfl

theorem no_store_if_ge (s : State) (candidate : Nat) (h : nextBoundary s ≤ candidate) :
    minimumStore s candidate = s.frame.mem := by
  simp only [minimumStore, ite_eq_right (Nat.not_lt.mpr h)]

theorem minimum_outside (s : State) (candidate a : Nat)
    (outside : a < s.frame.rsp ∨ s.frame.rsp + 8 ≤ a) :
    minimumStore s candidate a = s.frame.mem a := by
  by_cases h : candidate < nextBoundary s
  · rw [minimumStore, ite_eq_left h]
    exact writeLE_outside _ _ _ _ _ outside
  · rw [minimumStore, ite_eq_right h]

theorem minimum_progress (s : State) (candidate cursor : Nat)
    (old : cursor < nextBoundary s) (new : cursor < candidate) (width : candidate < 2^64) :
    cursor < readLE (minimumStore s candidate) s.frame.rsp 8 := by
  rw [minimum_exact s candidate width]
  omega

inductive Path where
  | matching | beforeRange | skip | done | undefined
  deriving DecidableEq, Repr

def advance (s : State) (m : ByteMemory) : State :=
  { s with frame := { s.frame with mem := m }, r8 := (s.r8 + 1) % (2^32) }

def nextState (s : State) (path : Path) : State :=
  match path with
  | .matching => advance s (minimumStore s s.r10)
  | .beforeRange => advance s (minimumStore s s.frame.regs.rbx)
  | _ => advance s s.frame.mem

theorem advance_index (s : State) (m : ByteMemory) (bounded : s.r8 < 32) :
    (advance s m).r8 = s.r8 + 1 := by
  change (s.r8 + 1) % (2^32) = s.r8 + 1
  exact Nat.mod_eq_of_lt (by omega)

theorem advance_geometry (s : State) (m : ByteMemory) :
    (advance s m).frame.rsp = s.frame.rsp ∧
    (advance s m).frame.regs = s.frame.regs ∧
    (advance s m).r9 = s.r9 ∧
    (advance s m).rcx = s.rcx ∧ (advance s m).r10 = s.r10 := by
  unfold advance
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

set_option maxHeartbeats 2000000 in
theorem matching_boundary (s : State) (width : s.r10 < 2^64) :
    nextBoundary (nextState s .matching) = min s.r10 (nextBoundary s) := by
  unfold nextBoundary nextState advance
  change readLE (minimumStore s s.r10) s.frame.rsp 8 = _
  exact minimum_exact s s.r10 width

set_option maxHeartbeats 2000000 in
theorem before_boundary (s : State) (width : s.frame.regs.rbx < 2^64) :
    nextBoundary (nextState s .beforeRange) = min s.frame.regs.rbx (nextBoundary s) := by
  unfold nextBoundary nextState advance
  change readLE (minimumStore s s.frame.regs.rbx) s.frame.rsp 8 = _
  exact minimum_exact s s.frame.regs.rbx width

theorem skip_boundary (s : State) :
    nextBoundary (nextState s .skip) = nextBoundary s := rfl

def publish (s : State) : State :=
  let m := writeLE s.frame.mem s.frame.regs.r14 8 (nextBoundary s)
  let f := { s.frame with rax := s.frame.regs.r15 % (2^32) }
  { s with frame := { f with mem := m } }

def reject (code : Nat) (s : State) : State :=
  { s with frame := { s.frame with rax := code } }

structure Result where
  target : Nat
  state : State
  rdx : Nat

/-- DONE loads NEXT before writing the output pointer. The undefined
entry only sets EAX and leaves the output untouched. RDX is otherwise
preserved by this window. The return sequence is certified separately. -/
def run (code : Nat) (l : Layout) (s : State) (rdx : Nat) (path : Path) : Result :=
  match path with
  | .done => ⟨l.ret, publish s, nextBoundary s⟩
  | .undefined => ⟨l.ret, reject code s, rdx⟩
  | .matching => ⟨l.loopEntry, nextState s .matching, rdx⟩
  | .beforeRange => ⟨l.loopEntry, nextState s .beforeRange, rdx⟩
  | .skip => ⟨l.loopEntry, nextState s .skip, rdx⟩

set_option maxHeartbeats 2000000 in
theorem done_output (s : State) (width : nextBoundary s < 2^64) :
    readLE (publish s).frame.mem s.frame.regs.r14 8 = nextBoundary s := by
  unfold publish
  change readLE (writeLE s.frame.mem s.frame.regs.r14 8 (nextBoundary s))
    s.frame.regs.r14 8 = _
  exact readLE_writeLE _ _ _ _ width

set_option maxHeartbeats 2000000 in
theorem done_type (s : State) (width : s.frame.regs.r15 < 2^32) :
    (publish s).frame.rax = s.frame.regs.r15 := by
  unfold publish
  change s.frame.regs.r15 % (2^32) = s.frame.regs.r15
  exact Nat.mod_eq_of_lt width

set_option maxHeartbeats 2000000 in
theorem done_outside (s : State) (a : Nat)
    (outside : a < s.frame.regs.r14 ∨ s.frame.regs.r14 + 8 ≤ a) :
    (publish s).frame.mem a = s.frame.mem a := by
  unfold publish
  change writeLE s.frame.mem s.frame.regs.r14 8 (nextBoundary s) a = s.frame.mem a
  exact writeLE_outside _ _ _ _ _ outside

theorem undefined_no_store (s : State) (l : Layout) (rdx : Nat) :
    (run 0xffffffff l s rdx .undefined).state.frame.rax = 0xffffffff ∧
    (run 0xffffffff l s rdx .undefined).state.frame.mem = s.frame.mem ∧
    (run 0xffffffff l s rdx .undefined).rdx = rdx := by
  unfold run reject
  exact ⟨rfl, rfl, rfl⟩

def entryOffset (path : Path) : Nat :=
  match path with
  | .matching => 0
  | .beforeRange => 12
  | .skip => 22
  | .done => 30
  | .undefined => 42

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout)
    (s : State) (rdx : Nat) (path : Path) : Option Result :=
  if (kernel.drop (start entry)).take 47 = image ∧
    destinations entry = expectedTargets entry l ∧ start entry + 47 = l.ret then
    some (run errorCode l s rdx path)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : State) (rdx : Nat) (path : Path) :
    linkedRun kernel entry l s rdx path = some (run 0xffffffff l s rdx path) := by
  have h : (kernel.drop (start entry)).take 47 = image ∧
    destinations entry = expectedTargets entry l ∧ start entry + 47 = l.ret :=
    ⟨linked.bytes, linked.targetsMatch, linked.retEntry⟩
  rw [linkedRun, ite_eq_left h, error_code]

end ProjectAssembly.BootCacheBoundaryUpdate
