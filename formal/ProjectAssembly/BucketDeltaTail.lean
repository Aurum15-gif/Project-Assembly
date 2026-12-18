import ProjectAssembly.BootOverlap

namespace ProjectAssembly.BucketDeltaTail

/-! The common 36-byte scalar tail of the boot-map and direct-map bucket
delta helpers. Offsets are relative to TEST R8D,R8D. The incoming R11 and
R9 are first and last bucket; R10 is previous last. The preceding interval
guards, shifts, RDX publication, and return-address transfer are not modeled. -/

def listing : List (List Nat) :=
  [[0x45, 0x85, 0xc0], [0x74, 0x0d], [0x49, 0xff, 0xc2],
   [0x74, 0x17], [0x4d, 0x39, 0xd3], [0x73, 0x03], [0x4d, 0x89, 0xd3],
   [0x4d, 0x39, 0xcb], [0x77, 0x0a], [0x4c, 0x89, 0xc8],
   [0x4c, 0x29, 0xd8], [0x48, 0xff, 0xc0], [0xc3], [0x31, 0xc0], [0xc3]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "BucketDeltaTail.hex") := by decide +kernel

theorem image_length : image.length = 36 := by decide +kernel

def W : Nat := 2 ^ 64

structure State where
  first : Nat
  prev : Nat
  rax : Nat := 0
  zf : Bool := false
  cf : Bool := false
  above : Bool := false

/-- The instruction-boundary model. CMP records unsigned carry and the
unsigned-above condition; INC only supplies ZF (it preserves carry). -/
def step (last : Nat) (valid : Bool) (pc : Nat) (s : State) : Option (Nat × State) :=
  match pc with
  | 0 => some (3, { s with zf := !valid, cf := false })
  | 3 => some (if s.zf then 18 else 5, s)
  | 5 => let v := (s.prev + 1) % W
         some (8, { s with prev := v, zf := decide (v = 0) })
  | 8 => some (if s.zf then 33 else 10, s)
  | 10 => some (13, { s with cf := decide (s.first < s.prev) })
  | 13 => some (if s.cf then 15 else 18, s)
  | 15 => some (18, { s with first := s.prev })
  | 18 => some (21, { s with above := decide (last < s.first) })
  | 21 => some (if s.above then 33 else 23, s)
  | 23 => some (26, { s with rax := last })
  | 26 => some (29, { s with rax := (s.rax + W - s.first) % W })
  | 29 => some (32, { s with rax := (s.rax + 1) % W })
  | 33 => some (35, { s with rax := 0, cf := false, zf := true })
  | _ => none

def run (last : Nat) (valid : Bool) : Nat → Nat → State → Option Nat
  | 0, _, _ => none
  | n + 1, pc, s =>
    if pc = 32 ∨ pc = 35 then some s.rax
    else match step last valid pc s with
      | none => none
      | some (next, t) => run last valid n next t

/-- Mathematical count of new buckets, including a previous maximum word
which excludes every possible new bucket. -/
def spec (first last previous : Nat) (valid : Bool) : Nat :=
  last + 1 - (if valid then max first (previous + 1) else first)

theorem finish (last : Nat) (valid : Bool) (s : State) (n : Nat)
    (bound : last + 1 < W) :
    run last valid (n + 6) 18 s = some (last + 1 - s.first) := by
  by_cases h : last < s.first
  · have zero : last + 1 - s.first = 0 := by omega
    simp [run, step, h, zero]
  · have le : s.first ≤ last := by omega
    have sub : (last + W - s.first) % W = last - s.first := by
      have e : last + W - s.first = (last - s.first) + W := by omega
      rw [e, Nat.add_mod, Nat.mod_self, Nat.add_zero, Nat.mod_mod]
      exact Nat.mod_eq_of_lt (by omega)
    have inc : (last - s.first + 1) % W = last + 1 - s.first := by
      rw [Nat.mod_eq_of_lt (by omega : last - s.first + 1 < W)]
      omega
    simp [run, step, h, sub, inc]

theorem refines (first last previous : Nat) (valid : Bool)
    (prevBound : previous < W) (lastBound : last + 1 < W) :
    run last valid 13 0 { first := first, prev := previous } =
      some (spec first last previous valid) := by
  cases valid
  · change run last false 11 18
        { first := first, prev := previous, zf := true, cf := false } = _
    rw [show (11 : Nat) = 5 + 6 from rfl, finish _ _ _ _ lastBound]
    rfl
  · by_cases wrap : previous + 1 = W
    · have z : (previous + 1) % W = 0 := by rw [wrap, Nat.mod_self]
      have noneLeft : last + 1 - max first (previous + 1) = 0 := by
        have h := Nat.le_max_right first (previous + 1)
        omega
      simp [run, step, spec, z, noneLeft]
    · have inc : (previous + 1) % W = previous + 1 := Nat.mod_eq_of_lt (by omega)
      by_cases clamp : first < previous + 1
      · have hm : max first (previous + 1) = previous + 1 := Nat.max_eq_right (by omega)
        have pre : run last true 13 0 { first := first, prev := previous } =
            run last true 6 18
              { first := previous + 1, prev := previous + 1, cf := true } := by
          simp [run, step, inc, clamp]
        rw [pre, show (6 : Nat) = 0 + 6 from rfl, finish _ _ _ _ lastBound]
        simp [spec, hm]
      · have hm : max first (previous + 1) = first := Nat.max_eq_left (by omega)
        have pre : run last true 13 0 { first := first, prev := previous } =
            run last true 7 18
              { first := first, prev := previous + 1, cf := false } := by
          simp [run, step, inc, clamp]
        rw [pre, show (7 : Nat) = 1 + 6 from rfl, finish _ _ _ _ lastBound]
        simp [spec, hm]

structure Linked (kernel : List Nat) (offset : Nat) : Prop where
  bytes : (kernel.drop offset).take 36 = image

def linkedRun (kernel : List Nat) (offset first last previous : Nat) (valid : Bool) : Option Nat :=
  if (kernel.drop offset).take 36 = image then
    run last valid 13 0 { first := first, prev := previous }
  else none

theorem linked_refines {kernel : List Nat} {offset : Nat} (linked : Linked kernel offset)
    (first last previous : Nat) (valid : Bool)
    (prevBound : previous < W) (lastBound : last + 1 < W) :
    linkedRun kernel offset first last previous valid =
      some (spec first last previous valid) := by
  simp [linkedRun, linked.bytes, refines _ _ _ _ prevBound lastBound]

end ProjectAssembly.BucketDeltaTail
