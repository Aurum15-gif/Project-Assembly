import ProjectAssembly.BootRangeByteStack

namespace ProjectAssembly.ElfRelativeRelocationStore

open ProjectAssembly.BootRangeBytes

/-- NASM encoding of MOV qword [RDI],RAX, the final write to an
allocator-owned, verified page-access alias. -/
def storeListing : List (List Nat) :=
  [[0x48, 0x89, 0x07]]

def storeImage : List Nat := storeListing.flatten

theorem certificate_matches :
    String.ofList (storeListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfRelativeRelocationStore.hex") := by
  decide +kernel

theorem window_length : storeImage.length = 3 := by
  decide +kernel

/-- The artifact verifier binds this exact window to the linked kernel image. -/
structure Linked (kernel : List Nat) (storeOffset : Nat) : Prop where
  storeBytes : (kernel.drop storeOffset).take 3 = storeImage

/-- Abstract effect of MOV [RDI],RAX. RDI is assumed to be the verified
writable page-access alias and RAX the preflighted rebased relocation value. -/
def executeRelativeStore (memory : ByteMemory) (target value : Nat) : ByteMemory :=
  writeLE memory target 8 value

def executeCertifiedInstruction (instruction : List Nat)
    (memory : ByteMemory) (target value : Nat) : ByteMemory :=
  if instruction = storeImage then executeRelativeStore memory target value else memory

theorem relative_store_writes_value (memory : ByteMemory)
    (target value i : Nat) (inside : i < 8) :
    executeRelativeStore memory target value (target + i) = digit value i := by
  unfold executeRelativeStore
  have lo : target ≤ target + i := by omega
  have hi : target + i < target + 8 := by omega
  rw [writeLE_inside memory target 8 value (target + i) lo hi]
  simp

theorem linked_instruction_matches {kernel : List Nat} {storeOffset : Nat}
    (linked : Linked kernel storeOffset) :
    (kernel.drop storeOffset).take 3 = storeImage :=
  linked.storeBytes

theorem linked_relative_store_writes_value {kernel : List Nat}
    {storeOffset : Nat} (linked : Linked kernel storeOffset)
    (memory : ByteMemory) (target value i : Nat) (inside : i < 8) :
    executeCertifiedInstruction ((kernel.drop storeOffset).take 3) memory target value
      (target + i) = digit value i := by
  rw [linked.storeBytes]
  simpa [executeCertifiedInstruction, storeImage] using
    relative_store_writes_value memory target value i inside

/-- A user mapping that preserves the eight stored bytes exposes the entire
rebased word. The alias correspondence itself remains a paging premise. -/
theorem linked_relative_store_user_read {kernel : List Nat}
    {storeOffset : Nat} (linked : Linked kernel storeOffset)
    (memory user : ByteMemory) (target address value : Nat)
    (fits : value < 256 ^ 8)
    (mapped : ∀ i, i < 8 → user (address + i) =
      executeCertifiedInstruction ((kernel.drop storeOffset).take 3)
        memory target value (target + i)) :
    readLE user address 8 = value := by
  apply ProjectAssembly.BootRangeByteStack.readLE_of_digits user address 8 value fits
  intro i inside
  exact (mapped i inside).trans
    (linked_relative_store_writes_value linked memory target value i inside)

/-- CMP qword [RDI], RAX immediately follows the store. -/
def compareListing : List (List Nat) := [[0x48, 0x39, 0x07]]
def compareImage : List Nat := compareListing.flatten

theorem compare_certificate_matches :
    String.ofList (compareListing.flatMap ProjectAssembly.BootSection.renderLine) =
      (include_str "ElfRelativeRelocationCompare.hex") := by
  decide +kernel

structure LinkedPair (kernel : List Nat) (storeOffset : Nat) : Prop extends
    Linked kernel storeOffset where
  compareBytes : (kernel.drop (storeOffset + 3)).take 3 = compareImage

/-- x86 CMP computes a wrapping subtraction. The observed zero flag is
equivalent to equality when both register operands fit in 64 bits. -/
def subtractZF (left right : Nat) : Bool :=
  decide ((left + 2^64 - right) % 2^64 = 0)

theorem subtractZF_eq (left right : Nat) (hl : left < 256 ^ 8)
    (hr : right < 256 ^ 8) : subtractZF left right = decide (left = right) := by
  have iffZero : (left + 2^64 - right) % 2^64 = 0 ↔ left = right := by
    change left < 18446744073709551616 at hl
    change right < 18446744073709551616 at hr
    change (left + 18446744073709551616 - right) % 18446744073709551616 = 0 ↔ left = right
    omega
  simp [subtractZF, iffZero]

/-- Only the ZF observation consumed by JNE is modeled. Unknown bytes
have no modeled result. -/
def compareZero (instruction : List Nat) (memory : ByteMemory)
    (target value : Nat) : Option Bool :=
  if instruction = compareImage then some (subtractZF (readLE memory target 8) value)
  else none

theorem linked_compare_result {kernel : List Nat} {off : Nat}
    (linked : LinkedPair kernel off) (memory : ByteMemory) (target value : Nat)
    (loaded : readLE memory target 8 < 256 ^ 8) (fits : value < 256 ^ 8) :
    compareZero ((kernel.drop (off + 3)).take 3) memory target value =
      some (decide (readLE memory target 8 = value)) := by
  simp [compareZero, linked.compareBytes, subtractZF_eq _ _ loaded fits]

theorem linked_compare_mismatch {kernel : List Nat} {off : Nat}
    (linked : LinkedPair kernel off) (memory : ByteMemory) (target value : Nat)
    (loaded : readLE memory target 8 < 256 ^ 8) (fits : value < 256 ^ 8)
    (mismatch : readLE memory target 8 ≠ value) :
    compareZero ((kernel.drop (off + 3)).take 3) memory target value = some false := by
  rw [linked_compare_result linked memory target value loaded fits]
  simp [mismatch]

theorem linked_store_compare_zero {kernel : List Nat} {off : Nat}
    (linked : LinkedPair kernel off) (memory : ByteMemory) (target value : Nat)
    (fits : value < 256 ^ 8) :
    compareZero ((kernel.drop (off + 3)).take 3)
      (executeCertifiedInstruction ((kernel.drop off).take 3) memory target value)
      target value = some true := by
  have readback := linked_relative_store_user_read linked.toLinked memory
    (executeCertifiedInstruction ((kernel.drop off).take 3) memory target value)
    target target value fits (fun _ _ => rfl)
  simp [compareZero, linked.compareBytes, readback, subtractZF_eq value value fits fits]

/-- One preflighted RDI/RAX pair presented to the linked store. -/
structure Relocation where
  target : Nat
  value : Nat

def Separated (a b : Relocation) : Prop :=
  a.target + 8 ≤ b.target ∨ b.target + 8 ≤ a.target

/-- Sequential effects of the same linked instruction on each visit.
Producing this trace from the NASM loop is a separate obligation. -/
def executeTrace (instruction : List Nat) (memory : ByteMemory) :
    List Relocation → ByteMemory
  | [] => memory
  | r :: rs => executeTrace instruction
      (executeCertifiedInstruction instruction memory r.target r.value) rs

theorem trace_append (instruction : List Nat) (memory : ByteMemory)
    (xs ys : List Relocation) :
    executeTrace instruction memory (xs ++ ys) =
      executeTrace instruction (executeTrace instruction memory xs) ys := by
  induction xs generalizing memory with
  | nil => rfl
  | cons r rs ih =>
    simp only [List.cons_append, executeTrace]
    exact ih _

theorem linked_trace_outside {kernel : List Nat} {storeOffset : Nat}
    (linked : Linked kernel storeOffset) (memory : ByteMemory)
    (rs : List Relocation) (a : Nat)
    (outside : ∀ r ∈ rs, a < r.target ∨ r.target + 8 ≤ a) :
    executeTrace ((kernel.drop storeOffset).take 3) memory rs a = memory a := by
  rw [linked.storeBytes]
  induction rs generalizing memory with
  | nil => rfl
  | cons r rs ih =>
    rw [executeTrace, ih _ (fun s hs => outside s (List.mem_cons.mpr (Or.inr hs)))]
    simpa [executeCertifiedInstruction, executeRelativeStore] using
      writeLE_outside memory r.target 8 r.value a (outside r (by simp))

theorem linked_trace_digits {kernel : List Nat} {storeOffset : Nat}
    (linked : Linked kernel storeOffset) (memory : ByteMemory)
    (rs : List Relocation) (disjoint : rs.Pairwise Separated)
    (r : Relocation) (member : r ∈ rs) (i : Nat) (inside : i < 8) :
    executeTrace ((kernel.drop storeOffset).take 3) memory rs (r.target + i) =
      digit r.value i := by
  induction rs generalizing memory with
  | nil => simp at member
  | cons s rs ih =>
    obtain ⟨apart, rest⟩ := List.pairwise_cons.mp disjoint
    rw [executeTrace]
    rcases List.mem_cons.mp member with h | h
    · subst s
      have outside : ∀ t ∈ rs, r.target + i < t.target ∨ t.target + 8 ≤ r.target + i := by
        intro t ht
        have sep := apart t ht
        unfold Separated at sep
        omega
      rw [linked_trace_outside linked _ rs _ outside]
      exact linked_relative_store_writes_value linked memory r.target r.value i inside
    · exact ih _ rest h

theorem linked_trace_user_read {kernel : List Nat} {storeOffset : Nat}
    (linked : Linked kernel storeOffset) (memory user : ByteMemory)
    (rs : List Relocation) (disjoint : rs.Pairwise Separated)
    (r : Relocation) (member : r ∈ rs) (fits : r.value < 256 ^ 8)
    (address : Nat) (mapped : ∀ i, i < 8 → user (address + i) =
      executeTrace ((kernel.drop storeOffset).take 3) memory rs (r.target + i)) :
    readLE user address 8 = r.value := by
  apply ProjectAssembly.BootRangeByteStack.readLE_of_digits user address 8 r.value fits
  intro i inside
  exact (mapped i inside).trans (linked_trace_digits linked memory rs disjoint r member i inside)

/-- Once alias resolution preserves alignment and distinctness, the
preflight conditions suffice for disjoint eight-byte writes. -/
theorem aligned_distinct_separated (rs : List Relocation)
    (aligned : ∀ r ∈ rs, r.target % 8 = 0)
    (distinct : rs.Pairwise (fun a b => a.target ≠ b.target)) :
    rs.Pairwise Separated := by
  induction rs with
  | nil => exact .nil
  | cons r rs ih =>
    obtain ⟨fresh, tail⟩ := List.pairwise_cons.mp distinct
    apply List.pairwise_cons.mpr
    constructor
    · intro s hs
      have hr := aligned r (by simp)
      have ht := aligned s (List.mem_cons.mpr (Or.inr hs))
      have ne := fresh s hs
      unfold Separated
      omega
    · exact ih (fun s hs => aligned s (List.mem_cons.mpr (Or.inr hs))) tail

theorem linked_two_image_read {kernel : List Nat} {storeOffset : Nat}
    (linked : Linked kernel storeOffset) (memory user : ByteMemory)
    (main interp : List Relocation)
    (aligned : ∀ r ∈ main ++ interp, r.target % 8 = 0)
    (distinct : (main ++ interp).Pairwise (fun a b => a.target ≠ b.target))
    (r : Relocation) (member : r ∈ main ∨ r ∈ interp)
    (fits : r.value < 256 ^ 8) (address : Nat)
    (mapped : ∀ i, i < 8 → user (address + i) =
      executeTrace ((kernel.drop storeOffset).take 3)
        (executeTrace ((kernel.drop storeOffset).take 3) memory main)
        interp (r.target + i)) :
    readLE user address 8 = r.value := by
  apply linked_trace_user_read linked memory user (main ++ interp)
    (aligned_distinct_separated _ aligned distinct) r (List.mem_append.mpr member) fits address
  intro i inside
  rw [trace_append]
  exact mapped i inside

/-- Stop at a failed or unrecognized comparison, matching the success
condition for proceeding to the next store. -/
def checkedTrace (store compare : List Nat) (memory : ByteMemory) :
    List Relocation → Option ByteMemory
  | [] => some memory
  | r :: rs =>
    let next := executeCertifiedInstruction store memory r.target r.value
    if compareZero compare next r.target r.value = some true then
      checkedTrace store compare next rs
    else none

theorem checked_trace_success {kernel : List Nat} {off : Nat}
    (linked : LinkedPair kernel off) (memory : ByteMemory)
    (rs : List Relocation) (fits : ∀ r ∈ rs, r.value < 256 ^ 8) :
    checkedTrace ((kernel.drop off).take 3) ((kernel.drop (off + 3)).take 3)
      memory rs = some (executeTrace ((kernel.drop off).take 3) memory rs) := by
  induction rs generalizing memory with
  | nil => rfl
  | cons r rs ih =>
    have ok := linked_store_compare_zero linked memory r.target r.value (fits r (by simp))
    simp [checkedTrace, executeTrace, ok]
    exact ih _ (fun s hs => fits s (List.mem_cons.mpr (Or.inr hs)))

/-- For any completed preflight trace of fitting stores to distinct
aligned aliases, every comparison succeeds, every requested result is
readable in the final alias memory and unrelated bytes are unchanged. -/
theorem checked_trace_postconditions {kernel : List Nat} {off : Nat}
    (linked : LinkedPair kernel off) (memory : ByteMemory) (rs : List Relocation)
    (fits : ∀ r ∈ rs, r.value < 256 ^ 8)
    (aligned : ∀ r ∈ rs, r.target % 8 = 0)
    (distinct : rs.Pairwise (fun a b => a.target ≠ b.target)) :
    ∃ finalMemory,
      checkedTrace ((kernel.drop off).take 3) ((kernel.drop (off + 3)).take 3)
        memory rs = some finalMemory ∧
      (∀ r ∈ rs, readLE finalMemory r.target 8 = r.value) ∧
      (∀ a, (∀ r ∈ rs, a < r.target ∨ r.target + 8 ≤ a) →
        finalMemory a = memory a) := by
  refine ⟨_, checked_trace_success linked memory rs fits, ?_, ?_⟩
  · intro r hr
    exact linked_trace_user_read linked.toLinked memory _ rs
      (aligned_distinct_separated rs aligned distinct) r hr (fits r hr)
      r.target (fun _ _ => rfl)
  · exact fun a outside => linked_trace_outside linked.toLinked memory rs a outside

/-- Page-number translation supplied as an explicit paging premise.
Injectivity of the page map is a premise on the active image pages. -/
def aliasAddress (pageMap : Nat → Nat) (address : Nat) : Nat :=
  pageMap (address / 4096) * 4096 + address % 4096

theorem alias_offset (pageMap : Nat → Nat) (address : Nat) :
    aliasAddress pageMap address % 4096 = address % 4096 := by
  unfold aliasAddress
  omega

theorem alias_page (pageMap : Nat → Nat) (address : Nat) :
    aliasAddress pageMap address / 4096 = pageMap (address / 4096) := by
  unfold aliasAddress
  omega

theorem alias_aligned (pageMap : Nat → Nat) (address : Nat)
    (aligned : address % 8 = 0) : aliasAddress pageMap address % 8 = 0 := by
  unfold aliasAddress
  omega

theorem alias_word_byte (pageMap : Nat → Nat) (address i : Nat)
    (aligned : address % 8 = 0) (inside : i < 8) :
    aliasAddress pageMap (address + i) = aliasAddress pageMap address + i := by
  have samePage : (address + i) / 4096 = address / 4096 := by omega
  unfold aliasAddress
  rw [samePage]
  omega

theorem alias_distinct (pageMap : Nat → Nat) (a b : Nat)
    (pages : pageMap (a / 4096) = pageMap (b / 4096) → a / 4096 = b / 4096)
    (different : a ≠ b) : aliasAddress pageMap a ≠ aliasAddress pageMap b := by
  intro eq
  have pageEq := congrArg (fun x => x / 4096) eq
  have offsetEq := congrArg (fun x => x % 4096) eq
  change aliasAddress pageMap a / 4096 = aliasAddress pageMap b / 4096 at pageEq
  change aliasAddress pageMap a % 4096 = aliasAddress pageMap b % 4096 at offsetEq
  rw [alias_page, alias_page] at pageEq
  rw [alias_offset, alias_offset] at offsetEq
  have samePage := pages pageEq
  omega

def aliasRelocation (pageMap : Nat → Nat) (r : Relocation) : Relocation :=
  ⟨aliasAddress pageMap r.target, r.value⟩

theorem alias_trace_separated (pageMap : Nat → Nat) (rs : List Relocation)
    (aligned : ∀ r ∈ rs, r.target % 8 = 0)
    (different : rs.Pairwise (fun a b => a.target ≠ b.target))
    (pages : ∀ a ∈ rs, ∀ b ∈ rs,
      pageMap (a.target / 4096) = pageMap (b.target / 4096) →
      a.target / 4096 = b.target / 4096) :
    (rs.map (aliasRelocation pageMap)).Pairwise Separated := by
  apply aligned_distinct_separated
  · intro r hr
    obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hr
    exact alias_aligned pageMap s.target (aligned s hs)
  · clear aligned
    induction rs with
    | nil => simp
    | cons r rs ih =>
      obtain ⟨fresh, tail⟩ := List.pairwise_cons.mp different
      rw [List.map_cons]
      apply List.pairwise_cons.mpr
      constructor
      · intro t ht
        obtain ⟨s, hs, rfl⟩ := List.mem_map.mp ht
        exact alias_distinct pageMap r.target s.target
          (pages r (by simp) s (by simp [hs])) (fresh s hs)
      · exact ih tail
          (fun a ha b hb => pages a (by simp [ha]) b (by simp [hb]))

theorem linked_alias_read {kernel : List Nat} {off : Nat}
    (linked : Linked kernel off) (pageMap : Nat → Nat) (rs : List Relocation)
    (aligned : ∀ r ∈ rs, r.target % 8 = 0)
    (different : rs.Pairwise (fun a b => a.target ≠ b.target))
    (pages : ∀ a ∈ rs, ∀ b ∈ rs,
      pageMap (a.target / 4096) = pageMap (b.target / 4096) →
      a.target / 4096 = b.target / 4096)
    (memory : ByteMemory) (r : Relocation) (member : r ∈ rs)
    (fits : r.value < 256 ^ 8) :
    readLE (fun a => executeTrace ((kernel.drop off).take 3) memory
      (rs.map (aliasRelocation pageMap)) (aliasAddress pageMap a)) r.target 8 = r.value := by
  apply linked_trace_user_read linked memory _
    _ (alias_trace_separated pageMap rs aligned different pages)
    (aliasRelocation pageMap r) (List.mem_map.mpr ⟨r, member, rfl⟩) fits r.target
  intro i hi
  exact congrArg (executeTrace ((kernel.drop off).take 3) memory
    (rs.map (aliasRelocation pageMap))) (alias_word_byte pageMap r.target i (aligned r member) hi)

end ProjectAssembly.ElfRelativeRelocationStore
