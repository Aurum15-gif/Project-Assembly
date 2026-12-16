import ProjectAssembly.Ext4ValidatorCode

namespace ProjectAssembly.Ext4.Validator

/-- Relative fetches use the same offsets as the encoding certificate. -/
def fetch (pc : Nat) : Option Line :=
  listing.find? (fun line => line.pc == pc)

def Line.successors (line : Line) : List Nat :=
  match line.op with
  | .jcc _ _ target => [target, line.after]
  | .jmp target => [target]
  | .ret => []
  | _ => [line.after]

/-- Read a short or near displacement back from the emitted bytes. Compare
in the integers so an out-of-range negative target cannot saturate to zero. -/
def relativeTarget (after : Nat) (width : Distance) (bytes : List Nat) : Option Int :=
  let raw := match bytes with
    | [a] => if width = Distance.short then some a else none
    | [a,b,c,d] => if width = Distance.near then some (a + 256*b + 65536*c + 16777216*d) else none
    | _ => none
  raw.map fun n =>
    if 2 * n < width.modulus then (after : Int) + n
    else (after : Int) + n - width.modulus

def Line.branchValid (line : Line) : Bool :=
  match line.op with
  | .jcc _ .short target => relativeTarget line.after .short (line.bytes.drop 1) == some target
  | .jcc _ .near target => relativeTarget line.after .near (line.bytes.drop 2) == some target
  | .jmp target => relativeTarget line.after .near (line.bytes.drop 1) == some target
  | _ => true

/-- Stack shape just before each instruction, top first, excluding the return address. -/
def frame (pc : Nat) : List Saved :=
  if pc = 0x50 ∨ pc = 0x10e then [.rbx]
  else if pc = 0x51 ∨ pc = 0x10d then [.rbp, .rbx]
  else if 0x53 ≤ pc ∧ pc ≤ 0x10b then [.r12, .rbp, .rbx]
  else []

def saveStep (op : Op) (stack : List Saved) : Option (List Saved) :=
  match op with
  | .push r => some (r :: stack)
  | .pop r => match stack with
    | [] => none
    | top :: rest => if r = top then some rest else none
  | _ => some stack

def Line.valid (line : Line) : Bool :=
  decide (0 < line.bytes.length) && decide (line.after ≤ image.length) &&
    ((image.drop line.pc).take line.bytes.length == line.bytes) &&
    line.branchValid && decide ((frame line.pc).length ≤ 3) &&
    (if line.op = .ret then frame line.pc == [] else !line.successors.isEmpty) &&
    line.successors.all fun pc =>
      (fetch pc).isSome && saveStep line.op (frame line.pc) == some (frame pc)

/-- Check a dense partition of the entire interval, with no padding or overlaps. -/
def contiguous (offset : Nat) : List Line → Bool
  | [] => offset == image.length
  | line :: rest => line.pc == offset && contiguous line.after rest

theorem layout_checked :
    listing.length = 83 ∧ contiguous 0 listing = true ∧
    image.all (fun b => decide (b < 256)) = true ∧ listing.all Line.valid = true := by
  decide +kernel

private theorem starts_after {rows : List Line} {start : Nat}
    (ok : contiguous start rows = true) {line : Line} (mem : line ∈ rows) :
    start ≤ line.pc := by
  induction rows generalizing start with
  | nil => contradiction
  | cons row rest ih =>
      simp only [contiguous, Bool.and_eq_true_iff, beq_iff_eq] at ok
      rcases List.mem_cons.mp mem with rfl | later
      · exact Nat.le_of_eq ok.1.symm
      · exact Nat.le_trans (by rw [← ok.1]; exact Nat.le_add_right _ _) (ih ok.2 later)

private theorem partition {rows : List Line} {start i : Nat}
    (ok : contiguous start rows = true) (lo : start ≤ i) (hi : i < image.length) :
    ∃ line ∈ rows, (line.pc ≤ i ∧ i < line.after) ∧
      ∀ other ∈ rows, other.pc ≤ i → i < other.after → other = line := by
  induction rows generalizing start with
  | nil => simp only [contiguous, beq_iff_eq] at ok; omega
  | cons row rest ih =>
      simp only [contiguous, Bool.and_eq_true_iff, beq_iff_eq] at ok
      by_cases inside : i < row.after
      · refine ⟨row, List.mem_cons_self, ⟨ok.1.symm ▸ lo, inside⟩, ?_⟩
        intro other mem before _
        rcases List.mem_cons.mp mem with rfl | later
        · rfl
        · have := starts_after ok.2 later
          omega
      · obtain ⟨line, mem, span, unique⟩ := ih ok.2 (by omega)
        refine ⟨line, List.mem_cons_of_mem _ mem, span, ?_⟩
        intro other h before after
        rcases List.mem_cons.mp h with rfl | later
        · exact False.elim (inside after)
        · exact unique _ later before after

theorem every_byte_covered {i : Nat} (inside : i < image.length) :
    ∃ line ∈ listing, (line.pc ≤ i ∧ i < line.after) ∧
      ∀ other ∈ listing, other.pc ≤ i → i < other.after → other = line :=
  partition layout_checked.2.1 (Nat.zero_le i) inside

/-- Every successful fetch names an actual, non-empty instruction in the linked slice. -/
theorem fetch_bounds {pc : Nat} {line : Line} (h : fetch pc = some line) :
    line.pc = pc ∧ 0 < line.bytes.length ∧ line.after ≤ image.length ∧
    (image.drop pc).take line.bytes.length = line.bytes ∧ line.branchValid = true := by
  unfold fetch at h
  have hp := List.find?_some h
  have pos : line.pc = pc := beq_iff_eq.mp hp
  have ok := List.all_eq_true.mp layout_checked.2.2.2 line (List.mem_of_find?_eq_some h)
  simp only [Line.valid, Bool.and_eq_true_iff, decide_eq_true_eq, beq_iff_eq] at ok
  rw [← pos]
  obtain ⟨⟨⟨⟨⟨⟨nonempty, bounded⟩, encoded⟩, branch⟩, _⟩, _⟩, _⟩ := ok
  exact ⟨rfl, nonempty, bounded, encoded, branch⟩

/-- The byte comparison made by the post-link check, independently of
where the linker places the procedure in the flat kernel. -/
def Linked (kernel : List Nat) (base : Nat) : Prop :=
  (kernel.drop base).take image.length = image

theorem linked_fetch {kernel : List Nat} {base pc : Nat} {line : Line}
    (linked : Linked kernel base) (h : fetch pc = some line) :
    (kernel.drop (base + pc)).take line.bytes.length = line.bytes := by
  obtain ⟨pos, _, bound, encoded, _⟩ := fetch_bounds h
  have fits : line.bytes.length ≤ image.length - pc := by
    unfold Line.after at bound
    omega
  unfold Linked at linked
  rw [← linked, List.drop_take, List.take_take, Nat.min_eq_left fits,
    List.drop_drop] at encoded
  exact encoded

/-- Every possible edge, including untaken branches and both back edges, lands
on a listed instruction and has exactly the destination's saved-register stack. -/
theorem valid_edge {pc dst : Nat} {line : Line}
    (h : fetch pc = some line) (edge : dst ∈ line.successors) :
    (fetch dst).isSome = true ∧ saveStep line.op (frame pc) = some (frame dst) := by
  have pos := (fetch_bounds h).1
  have ok := List.all_eq_true.mp layout_checked.2.2.2 line (List.mem_of_find?_eq_some h)
  have edges := (Bool.and_eq_true_iff.mp ok).2
  have result := Bool.and_eq_true_iff.mp (List.all_eq_true.mp edges dst edge)
  exact ⟨result.1, pos ▸ (beq_iff_eq.mp result.2)⟩

/-- All finite prefixes of control-flow paths, with arbitrary branch outcomes. -/
inductive Reachable : Nat → List Saved → Prop
  | entry : Reachable 0 []
  | step {pc stack line dst stack'} : Reachable pc stack → fetch pc = some line →
      dst ∈ line.successors → saveStep line.op stack = some stack' → Reachable dst stack'

theorem reachable_safe {pc : Nat} {stack : List Saved} (path : Reachable pc stack) :
    (fetch pc).isSome = true ∧ stack = frame pc ∧ stack.length ≤ 3 ∧
    ∀ line, fetch pc = some line → line.op = .ret → stack = [] := by
  have inv : (fetch pc).isSome = true ∧ stack = frame pc := by
    induction path with
    | entry => exact ⟨rfl, rfl⟩
    | step _ h edge saved ih =>
        obtain ⟨existsDst, frameDst⟩ := valid_edge h edge
        rw [ih.2, frameDst] at saved
        exact ⟨existsDst, (Option.some.inj saved).symm⟩
  obtain ⟨line, h⟩ := Option.isSome_iff_exists.mp inv.1
  have ok := List.all_eq_true.mp layout_checked.2.2.2 line (List.mem_of_find?_eq_some h)
  simp only [Line.valid, Bool.and_eq_true_iff, decide_eq_true_eq, (fetch_bounds h).1] at ok
  refine ⟨inv.1, inv.2, inv.2 ▸ ok.1.1.2, ?_⟩
  intro actual fetched ret
  rw [h] at fetched
  cases Option.some.inj fetched
  have empty := ok.1.2
  simp only [ret, ↓reduceIte, beq_iff_eq] at empty
  exact inv.2.trans empty

end ProjectAssembly.Ext4.Validator
