import Std

namespace ProjectAssembly.Ext4

inductive NodeKind
  | regular
  | directory
  | symlink
  | other
  deriving DecidableEq, Repr

structure Row where
  inode : Nat
  kind : NodeKind
  links : Nat
  references : Nat
  hasPrivateData : Bool
  deriving DecidableEq, Repr

/-- All assembly eligibility guards for this bounded regular-row model. -/
def reclaimable (row : Row) (pinned : Bool) : Prop :=
  11 ≤ row.inode ∧
  row.kind = NodeKind.regular ∧
  row.links = row.references ∧
  row.hasPrivateData = false ∧
  pinned = false

/-- Executable form of the assembly's equality-based eligibility predicate.
    Zero-link detached rows are eligible when both counts are zero. -/
def reclaimableB (row : Row) (pinned : Bool) : Bool :=
  decide (11 ≤ row.inode) &&
  decide (row.kind = NodeKind.regular) &&
  decide (row.links = row.references) &&
  decide (row.hasPrivateData = false) &&
  decide (pinned = false)

theorem reclaimableB_eq_true_iff (row : Row) (pinned : Bool) :
    reclaimableB row pinned = true ↔ reclaimable row pinned := by
  simp [reclaimableB, reclaimable, and_assoc]

/-- Count every occurrence of an inode in one directory's validated entries. -/
def referenceCount (target : Nat) : List Nat → Nat
  | [] => 0
  | head :: tail =>
      (if target = head then 1 else 0) + referenceCount target tail

/-- Exact multiplicity across all currently visible directories. -/
def globalReferenceCount (target : Nat) (directories : List (List Nat)) : Nat :=
  referenceCount target directories.flatten

theorem referenceCount_positive_iff_mem (target : Nat) :
    ∀ entries : List Nat, 0 < referenceCount target entries ↔ target ∈ entries := by
  intro entries
  induction entries with
  | nil =>
      simp [referenceCount]
  | cons head tail ih =>
      by_cases h : target = head
      · simp [referenceCount, h]
        omega
      · simp [referenceCount, h, ih]

theorem globalReferenceCount_positive_iff_mem
    (target : Nat) (directories : List (List Nat)) :
    0 < globalReferenceCount target directories ↔ target ∈ directories.flatten := by
  exact referenceCount_positive_iff_mem target directories.flatten

/-- Failed or incomplete directory I/O must conservatively report occupied. -/
def scanResult (complete : Bool) (target : Nat) (entries : List Nat) : Bool :=
  if complete then decide (0 < referenceCount target entries) else true

theorem incomplete_scan_is_occupied (target : Nat) (entries : List Nat) :
    scanResult false target entries = true := by
  simp [scanResult]

theorem complete_scan_detects_reference {target : Nat} {entries : List Nat}
    (h : target ∈ entries) :
    scanResult true target entries = true := by
  have hPositive : 0 < referenceCount target entries :=
    (referenceCount_positive_iff_mem target entries).2 h
  simp [scanResult, hPositive]

theorem complete_scan_proves_absence {target : Nat} {entries : List Nat}
    (h : target ∉ entries) :
    scanResult true target entries = false := by
  have hNotPositive : ¬ 0 < referenceCount target entries := by
    intro hPositive
    exact h ((referenceCount_positive_iff_mem target entries).1 hPositive)
  simp [scanResult, hNotPositive]

def globalScanResult (complete : Bool) (target : Nat)
    (directories : List (List Nat)) : Bool :=
  scanResult complete target directories.flatten

theorem incomplete_global_scan_is_occupied
    (target : Nat) (directories : List (List Nat)) :
    globalScanResult false target directories = true := by
  simp [globalScanResult, scanResult]

theorem complete_global_scan_detects_reference
    {target : Nat} {directories : List (List Nat)}
    (h : target ∈ directories.flatten) :
    globalScanResult true target directories = true := by
  exact complete_scan_detects_reference h

theorem complete_global_scan_proves_absence
    {target : Nat} {directories : List (List Nat)}
    (h : target ∉ directories.flatten) :
    globalScanResult true target directories = false := by
  exact complete_scan_proves_absence h

def referenceCountConsistent (row : Row) (directories : List (List Nat)) : Prop :=
  row.references = globalReferenceCount row.inode directories

theorem positive_reference_count_has_directory_entry
    {row : Row} {directories : List (List Nat)}
    (hConsistent : referenceCountConsistent row directories)
    (hPositive : 0 < row.references) :
    row.inode ∈ directories.flatten := by
  have hGlobalPositive : 0 < globalReferenceCount row.inode directories := by
    unfold referenceCountConsistent at hConsistent
    rw [← hConsistent]
    exact hPositive
  exact (globalReferenceCount_positive_iff_mem row.inode directories).1 hGlobalPositive

abbrev Slot := Option (Row × Bool)

def SlotRelation (before after : Slot) : Prop :=
  match before, after with
  | none, none => True
  | some (row, pinned), none => reclaimable row pinned
  | some (row, pinned), some (row', pinned') =>
      row' = row ∧ pinned' = pinned
  | none, some _ => False

inductive SlotwiseRefinement : List Slot → List Slot → Prop where
  | nil : SlotwiseRefinement [] []
  | cons {before after : Slot} {inputs outputs : List Slot}
      (head : SlotRelation before after)
      (tail : SlotwiseRefinement inputs outputs) :
      SlotwiseRefinement (before :: inputs) (after :: outputs)

/-- Sweep in stable slot order, stopping once the desired free-slot budget is met. -/
def reclaimUntil (desired free : Nat) : List Slot → List Slot
  | [] => []
  | none :: rest => none :: reclaimUntil desired free rest
  | some (row, pinned) :: rest =>
      if decide (free < desired) && reclaimableB row pinned then
        none :: reclaimUntil desired (free + 1) rest
      else
        some (row, pinned) :: reclaimUntil desired free rest

/-- Count slots that transition from occupied to free; pre-existing holes do not count. -/
def newlyCleared : List Slot → List Slot → Nat
  | [], _ => 0
  | _ :: _, [] => 0
  | beforeHead :: beforeTail, afterHead :: afterTail =>
      (match beforeHead, afterHead with
       | some _, none => 1
       | _, _ => 0) + newlyCleared beforeTail afterTail

theorem reclaimUntil_refines (desired : Nat) :
    ∀ (free : Nat) (slots : List Slot),
      SlotwiseRefinement slots (reclaimUntil desired free slots) := by
  intro free slots
  induction slots generalizing free with
  | nil =>
      exact SlotwiseRefinement.nil
  | cons slot rest ih =>
      cases slot with
      | none =>
          simp only [reclaimUntil]
          exact SlotwiseRefinement.cons (by simp [SlotRelation]) (ih free)
      | some pair =>
          rcases pair with ⟨row, pinned⟩
          by_cases hFree : free < desired
          · by_cases hEligible : reclaimable row pinned
            · have hBool : reclaimableB row pinned = true :=
                (reclaimableB_eq_true_iff row pinned).2 hEligible
              simp [reclaimUntil, hFree, hBool]
              exact SlotwiseRefinement.cons
                (by change reclaimable row pinned; exact hEligible)
                (ih (free + 1))
            · have hBool : reclaimableB row pinned = false := by
                cases hb : reclaimableB row pinned with
                | false => rfl
                | true =>
                    exact False.elim (hEligible ((reclaimableB_eq_true_iff row pinned).1 hb))
              simp [reclaimUntil, hFree, hBool]
              exact SlotwiseRefinement.cons (by simp [SlotRelation]) (ih free)
          · simp [reclaimUntil, hFree]
            exact SlotwiseRefinement.cons (by simp [SlotRelation]) (ih free)

theorem reclaimUntil_preserves_slot_count (desired : Nat) :
    ∀ (free : Nat) (slots : List Slot),
      (reclaimUntil desired free slots).length = slots.length := by
  intro free slots
  induction slots generalizing free with
  | nil =>
      rfl
  | cons slot rest ih =>
      cases slot with
      | none =>
          simpa [reclaimUntil] using ih free
      | some pair =>
          rcases pair with ⟨row, pinned⟩
          by_cases hFree : free < desired
          · by_cases hEligible : reclaimable row pinned
            · have hBool : reclaimableB row pinned = true :=
                (reclaimableB_eq_true_iff row pinned).2 hEligible
              simpa [reclaimUntil, hFree, hBool] using ih (free + 1)
            · have hBool : reclaimableB row pinned = false := by
                cases hb : reclaimableB row pinned with
                | false => rfl
                | true =>
                    exact False.elim (hEligible ((reclaimableB_eq_true_iff row pinned).1 hb))
              simpa [reclaimUntil, hFree, hBool] using ih free
          · simpa [reclaimUntil, hFree] using ih free

/-- The sweep clears at most the number of slots needed to meet the budget.
    In particular, if free >= desired, no occupied slot is cleared. -/
theorem reclaimUntil_cleared_count_le_budget (desired free : Nat) (slots : List Slot) :
    newlyCleared slots (reclaimUntil desired free slots) ≤ desired - free := by
  induction slots generalizing free with
  | nil =>
      simp [newlyCleared]
  | cons slot rest ih =>
      cases slot with
      | none =>
          simpa [reclaimUntil, newlyCleared] using ih free
      | some pair =>
          rcases pair with ⟨row, pinned⟩
          by_cases hFree : free < desired
          · by_cases hEligible : reclaimable row pinned
            · have hBool : reclaimableB row pinned = true :=
                (reclaimableB_eq_true_iff row pinned).2 hEligible
              simp [reclaimUntil, newlyCleared, hFree, hBool]
              have hBound := ih (free + 1)
              omega
            · have hBool : reclaimableB row pinned = false := by
                cases hb : reclaimableB row pinned with
                | false => rfl
                | true =>
                    exact False.elim (hEligible ((reclaimableB_eq_true_iff row pinned).1 hb))
              simpa [reclaimUntil, newlyCleared, hFree, hBool] using ih free
          · simpa [reclaimUntil, newlyCleared, hFree] using ih free

theorem identity_refinement (slots : List Slot) :
    SlotwiseRefinement slots slots := by
  induction slots with
  | nil =>
      exact SlotwiseRefinement.nil
  | cons slot rest ih =>
      cases slot with
      | none =>
          exact SlotwiseRefinement.cons (by simp [SlotRelation]) ih
      | some pair =>
          rcases pair with ⟨row, pinned⟩
          exact SlotwiseRefinement.cons (by simp [SlotRelation]) ih

structure Boundary where
  sparseMount : Bool
  namespaceDirty : Bool
  writebackFailed : Bool
  nearCapacity : Bool
  deriving DecidableEq, Repr

def boundaryAllowsReclaim (boundary : Boundary) : Prop :=
  boundary.sparseMount = true ∧
  boundary.namespaceDirty = false ∧
  boundary.writebackFailed = false ∧
  boundary.nearCapacity = true

def boundaryAllowsReclaimB (boundary : Boundary) : Bool :=
  boundary.sparseMount && !boundary.namespaceDirty &&
  !boundary.writebackFailed && boundary.nearCapacity

theorem boundaryAllowsReclaimB_eq_true_iff (boundary : Boundary) :
    boundaryAllowsReclaimB boundary = true ↔ boundaryAllowsReclaim boundary := by
  cases boundary <;> simp [boundaryAllowsReclaimB, boundaryAllowsReclaim, and_assoc]

def reclaimAtBoundary (boundary : Boundary) (desired free : Nat)
    (slots : List Slot) : List Slot :=
  if boundaryAllowsReclaimB boundary then
    reclaimUntil desired free slots
  else
    slots

theorem reclaimAtBoundary_refines
    (boundary : Boundary) (desired free : Nat) (slots : List Slot) :
    SlotwiseRefinement slots (reclaimAtBoundary boundary desired free slots) := by
  cases h : boundaryAllowsReclaimB boundary with
  | false =>
      simp [reclaimAtBoundary, h]
      exact identity_refinement slots
  | true =>
      simp [reclaimAtBoundary, h]
      exact reclaimUntil_refines desired free slots

theorem reclaimAtBoundary_preserves_slot_count
    (boundary : Boundary) (desired free : Nat) (slots : List Slot) :
    (reclaimAtBoundary boundary desired free slots).length = slots.length := by
  cases h : boundaryAllowsReclaimB boundary with
  | false =>
      simp [reclaimAtBoundary, h]
  | true =>
      simp [reclaimAtBoundary, h]
      exact reclaimUntil_preserves_slot_count desired free slots

theorem reclaimAtBoundary_disabled
    (boundary : Boundary) (desired free : Nat) (slots : List Slot)
    (h : ¬ boundaryAllowsReclaim boundary) :
    reclaimAtBoundary boundary desired free slots = slots := by
  have hBool : boundaryAllowsReclaimB boundary = false := by
    cases hb : boundaryAllowsReclaimB boundary with
    | false => rfl
    | true =>
        exact False.elim (h ((boundaryAllowsReclaimB_eq_true_iff boundary).1 hb))
  simp [reclaimAtBoundary, hBool]

theorem pinned_row_not_reclaimable (row : Row) :
    ¬ reclaimable row true := by
  simp [reclaimable]

theorem materialized_row_not_reclaimable
    {row : Row} {pinned : Bool} (h : row.hasPrivateData = true) :
    ¬ reclaimable row pinned := by
  simp [reclaimable, h]

theorem reserved_inode_not_reclaimable
    {row : Row} {pinned : Bool} (h : row.inode < 11) :
    ¬ reclaimable row pinned := by
  simp [reclaimable, Nat.not_le_of_gt h]

theorem nonregular_row_not_reclaimable
    {row : Row} {pinned : Bool} (h : row.kind ≠ NodeKind.regular) :
    ¬ reclaimable row pinned := by
  simp [reclaimable, h]

theorem reference_count_mismatch_not_reclaimable
    {row : Row} {pinned : Bool} (h : row.links ≠ row.references) :
    ¬ reclaimable row pinned := by
  simp [reclaimable, h]

theorem detached_zero_count_row_reclaimable
    {row : Row}
    (hInode : 11 ≤ row.inode)
    (hKind : row.kind = NodeKind.regular)
    (hLinks : row.links = 0)
    (hReferences : row.references = 0)
    (hNoData : row.hasPrivateData = false) :
    reclaimable row false := by
  unfold reclaimable
  exact ⟨hInode, hKind, by omega, hNoData, rfl⟩

end ProjectAssembly.Ext4
