import ProjectAssembly.BootPlannerPagingValidation

namespace ProjectAssembly.BootPlannerCacheImage

open ProjectAssembly.Ext4

def listing : List (List Nat) :=
  [[0x41, 0x83, 0x3e, 0x00],
   [0x0f, 0x84, 0xe3, 0x05, 0x00, 0x00],
   [0x41, 0x8b, 0x06],
   [0x83, 0xe0, 0x0b],
   [0x83, 0xf8, 0x0b],
   [0x0f, 0x85, 0xd4, 0x05, 0x00, 0x00],
   [0x49, 0x8b, 0x46, 0x20],
   [0x48, 0xc1, 0xe8, 0x18],
   [0x25, 0xff, 0x00, 0x00, 0x00],
   [0x83, 0xf8, 0x00],
   [0x0f, 0x85, 0xbe, 0x05, 0x00, 0x00],
   [0x0f, 0x20, 0xc0],
   [0x49, 0x3b, 0x86, 0x90, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0xae, 0x05, 0x00, 0x00],
   [0x48, 0xa9, 0x00, 0x00, 0x00, 0x60],
   [0x0f, 0x85, 0xa2, 0x05, 0x00, 0x00],
   [0x48, 0x8d, 0x05, 0xac, 0x15, 0xfc, 0xff],
   [0x49, 0x3b, 0x44, 0x24, 0x60],
   [0x0f, 0x85, 0x82, 0x05, 0x00, 0x00],
   [0x49, 0x8b, 0x44, 0x24, 0x60],
   [0x49, 0x03, 0x44, 0x24, 0x68],
   [0x0f, 0x82, 0x72, 0x05, 0x00, 0x00],
   [0x48, 0x8d, 0x15, 0x9a, 0x2d, 0x23, 0x00],
   [0x48, 0x39, 0xd0],
   [0x0f, 0x85, 0x62, 0x05, 0x00, 0x00],
   [0x48, 0x89, 0x44, 0x24, 0x08]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootPlannerCacheImage.hex") := by decide +kernel

theorem image_length : image.length = 130 := by decide +kernel

def start (planner : Nat) : Nat := planner + 0x676

/-- All eight conditional branch destinations and the two RIP-relative
LEA destinations are bound to the actual flat-image symbols. -/
structure Linked (kernel : List Nat)
    (planner cacheReject imageReject imageStart imageEnd : Nat) : Prop where
  bytes : (kernel.drop (start planner)).take 130 = image
  cache1 : start planner + 0x0a + 0x5e3 = cacheReject
  cache2 : start planner + 0x19 + 0x5d4 = cacheReject
  cache3 : start planner + 0x2f + 0x5be = cacheReject
  cache4 : start planner + 0x3f + 0x5ae = cacheReject
  cache5 : start planner + 0x4b + 0x5a2 = cacheReject
  image1 : start planner + 0x5d + 0x582 = imageReject
  image2 : start planner + 0x6d + 0x572 = imageReject
  image3 : start planner + 0x7d + 0x562 = imageReject
  baseLea : imageStart + 0x3ea54 = start planner + 0x52
  endLea : start planner + 0x74 + 0x232d9a = imageEnd
  imageStartZero : imageStart = 0

structure Inputs where
  paging : BootPlannerPagingValidation.Inputs
  cacheFlags : Fin (2^32)
  pat : Fin word64Modulus
  cr0 : Fin word64Modulus
  cr0Snapshot : Fin word64Modulus
  loadBase : Fin word64Modulus
  imageEndOffset : Nat
  kernelBase : Fin word64Modulus
  kernelSize : Fin word64Modulus

def cacheMask (i : Inputs) : Nat := i.cacheFlags.val &&& 11
def pat3 (i : Inputs) : Nat := (i.pat.val >>> 24) &&& 255
def cr0Mask (i : Inputs) : Nat := i.cr0.val &&& 0x60000000
def imageEndValue (i : Inputs) : Nat := i.loadBase.val + i.imageEndOffset
def runtimeEnd (i : Inputs) : Nat := imageEndValue i % word64Modulus
def bootEnd (i : Inputs) : Nat := i.kernelBase.val + i.kernelSize.val

structure CacheValid (i : Inputs) : Prop where
  nonzero : i.cacheFlags.val ≠ 0
  requiredBits : cacheMask i = 11
  patUC : pat3 i = 0
  snapshotMatches : i.cr0.val = i.cr0Snapshot.val
  cacheEnabled : cr0Mask i = 0

structure Valid (i : Inputs) : Prop where
  cache : CacheValid i
  baseMatches : i.loadBase.val = i.kernelBase.val
  noCarry : bootEnd i < word64Modulus
  endNoWrap : imageEndValue i < word64Modulus
  endMatches : bootEnd i = imageEndValue i

structure Machine where
  paging : BootPlannerPagingValidation.Machine
  rax : Nat
  rdx : Nat
  endLocal : Nat
  deriving DecidableEq, Repr

def acceptedState (i : Inputs) (s : Machine) : Machine :=
  { s with rax := runtimeEnd i, rdx := runtimeEnd i, endLocal := runtimeEnd i }

/-- Grouped instruction semantics at each guard boundary. All loads
are from stable mapped snapshots, and CR0 and the load base are supplied
by the execution context. LEA and ADD use 64-bit modular arithmetic.
The prior paging state is preserved; only the abstract RSP+8 local is
updated on successful fallthrough. -/
def step (i : Inputs) (pc : Nat) (s : Machine) : Option (Nat × Machine) :=
  match pc with
  | 0x676 => some (if i.cacheFlags.val = 0 then 0xc63 else 0x680, s)
  | 0x680 =>
    some (if cacheMask i = 11 then 0x68f else 0xc63,
      { s with rax := cacheMask i })
  | 0x68f =>
    some (if pat3 i = 0 then 0x6a5 else 0xc63,
      { s with rax := pat3 i })
  | 0x6a5 =>
    some (if i.cr0.val = i.cr0Snapshot.val then 0x6b5 else 0xc63,
      { s with rax := i.cr0.val })
  | 0x6b5 => some (if cr0Mask i = 0 then 0x6c1 else 0xc63, s)
  | 0x6c1 =>
    some (if i.loadBase.val = i.kernelBase.val then 0x6d3 else 0xc55,
      { s with rax := i.loadBase.val })
  | 0x6d3 =>
    some (if word64Modulus ≤ bootEnd i then 0xc55 else 0x6e3,
      { s with rax := bootEnd i % word64Modulus })
  | 0x6e3 =>
    some (if s.rax = runtimeEnd i then 0x6f3 else 0xc55,
      { s with rdx := runtimeEnd i })
  | 0x6f3 => some (0x6f8, { s with endLocal := s.rax })
  | _ => none

def run (i : Inputs) : Nat → Nat → Machine → Option (Nat × Machine)
  | 0, _, _ => none
  | fuel + 1, pc, s =>
    if pc = 0x6f8 ∨ pc = 0xc63 ∨ pc = 0xc55 then some (pc, s)
    else match step i pc s with
      | none => none
      | some (next, t) => run i fuel next t

theorem run_accepts (i : Inputs) (s : Machine) (valid : Valid i) :
    run i 12 0x676 s = some (0x6f8, acceptedState i s) := by
  have noCarry : ¬ word64Modulus ≤ bootEnd i := Nat.not_le.mpr valid.noCarry
  have addResult : bootEnd i % word64Modulus = runtimeEnd i := by
    rw [valid.endMatches]
    rfl
  simp [run, step, acceptedState, valid.cache.nonzero,
    valid.cache.requiredBits, valid.cache.patUC, valid.cache.snapshotMatches,
    valid.cache.cacheEnabled, valid.baseMatches, noCarry, addResult]

theorem run_rejects_zero_flags (i : Inputs) (s : Machine)
    (zero : i.cacheFlags.val = 0) :
    run i 12 0x676 s = some (0xc63, s) := by
  simp [run, step, zero]

theorem run_rejects_missing_bits (i : Inputs) (s : Machine)
    (nonzero : i.cacheFlags.val ≠ 0) (bad : cacheMask i ≠ 11) :
    run i 12 0x676 s = some (0xc63, { s with rax := cacheMask i }) := by
  simp [run, step, nonzero, bad]

theorem run_rejects_pat (i : Inputs) (s : Machine)
    (nonzero : i.cacheFlags.val ≠ 0) (bits : cacheMask i = 11)
    (bad : pat3 i ≠ 0) :
    run i 12 0x676 s = some (0xc63, { s with rax := pat3 i }) := by
  simp [run, step, nonzero, bits, bad]

theorem run_rejects_snapshot (i : Inputs) (s : Machine)
    (nonzero : i.cacheFlags.val ≠ 0) (bits : cacheMask i = 11)
    (patUC : pat3 i = 0) (bad : i.cr0.val ≠ i.cr0Snapshot.val) :
    run i 12 0x676 s = some (0xc63, { s with rax := i.cr0.val }) := by
  simp [run, step, nonzero, bits, patUC, bad]

theorem run_rejects_cr0 (i : Inputs) (s : Machine)
    (nonzero : i.cacheFlags.val ≠ 0) (bits : cacheMask i = 11)
    (patUC : pat3 i = 0) (snapshotEqual : i.cr0.val = i.cr0Snapshot.val)
    (bad : cr0Mask i ≠ 0) :
    run i 12 0x676 s = some (0xc63, { s with rax := i.cr0.val }) := by
  simp [run, step, nonzero, bits, patUC, snapshotEqual, bad]

theorem run_rejects_image_base (i : Inputs) (s : Machine)
    (cache : CacheValid i) (bad : i.loadBase.val ≠ i.kernelBase.val) :
    run i 12 0x676 s = some (0xc55, { s with rax := i.loadBase.val }) := by
  simp [run, step, cache.nonzero, cache.requiredBits, cache.patUC,
    cache.snapshotMatches, cache.cacheEnabled, bad]

theorem run_rejects_image_overflow (i : Inputs) (s : Machine)
    (cache : CacheValid i) (baseMatches : i.loadBase.val = i.kernelBase.val)
    (carry : word64Modulus ≤ bootEnd i) :
    run i 12 0x676 s =
      some (0xc55, { s with rax := bootEnd i % word64Modulus }) := by
  simp [run, step, cache.nonzero, cache.requiredBits, cache.patUC,
    cache.snapshotMatches, cache.cacheEnabled, baseMatches, carry]

theorem run_rejects_image_end (i : Inputs) (s : Machine)
    (cache : CacheValid i) (baseMatches : i.loadBase.val = i.kernelBase.val)
    (noWrap : bootEnd i < word64Modulus) (bad : bootEnd i ≠ runtimeEnd i) :
    run i 12 0x676 s =
      some (0xc55, { s with rax := bootEnd i, rdx := runtimeEnd i }) := by
  have noCarry : ¬ word64Modulus ≤ bootEnd i := Nat.not_le.mpr noWrap
  have addResult : bootEnd i % word64Modulus = bootEnd i := Nat.mod_eq_of_lt noWrap
  simp [run, step, cache.nonzero, cache.requiredBits, cache.patUC,
    cache.snapshotMatches, cache.cacheEnabled, baseMatches, noCarry,
    addResult, bad]

/-- Successful fallthrough leaves the prior plan pointer, paging mode and
diagnostic state unchanged, and stores the nonwrapping exclusive image end. -/
theorem acceptedImageEnd (i : Inputs) (s : Machine) (valid : Valid i) :
    (acceptedState i s).paging = s.paging ∧
    (acceptedState i s).endLocal = bootEnd i ∧
    (acceptedState i s).endLocal = imageEndValue i := by
  have endpoint : runtimeEnd i = imageEndValue i := Nat.mod_eq_of_lt valid.endNoWrap
  exact ⟨rfl, endpoint.trans valid.endMatches.symm, endpoint⟩

theorem sourcePointersNoWrap (i : Inputs)
    (valid : BootPlannerPreflight.PointerValid i.paging.planner.raw.preflight) :
    i.paging.planner.raw.preflight.entry.context.bootInfo + 176 < word64Modulus ∧
    i.paging.planner.raw.preflight.entry.context.cachePolicyInfo + 152 < word64Modulus :=
  ⟨valid.bootNoWrap, valid.cacheNoWrap⟩

def linkedRun (kernel : List Nat) (planner endOffset : Nat)
    (i : Inputs) (s : Machine) : Option (Nat × Machine) :=
  if (kernel.drop (start planner)).take 130 = image ∧ i.imageEndOffset = endOffset
  then run i 12 0x676 s else none

theorem linkedRun_refines {kernel : List Nat}
    {planner cacheReject imageReject imageStart endOffset : Nat}
    (linked : Linked kernel planner cacheReject imageReject imageStart endOffset)
    (i : Inputs) (s : Machine) (endLinked : i.imageEndOffset = endOffset) :
    linkedRun kernel planner endOffset i s = run i 12 0x676 s ∧
    cacheReject = planner + 0xc63 ∧ imageReject = planner + 0xc55 := by
  refine ⟨?_, ?_, ?_⟩
  · simp [linkedRun, linked.bytes, endLinked]
  · have h := linked.cache1
    unfold start at h
    omega
  · have h := linked.image1
    unfold start at h
    omega

theorem linked_accepts {kernel : List Nat}
    {planner cacheReject imageReject imageStart endOffset : Nat}
    (linked : Linked kernel planner cacheReject imageReject imageStart endOffset)
    (i : Inputs) (s : Machine) (endLinked : i.imageEndOffset = endOffset)
    (valid : Valid i) :
    linkedRun kernel planner endOffset i s = some (0x6f8, acceptedState i s) := by
  rw [(linkedRun_refines linked i s endLinked).1]
  exact run_accepts i s valid

end ProjectAssembly.BootPlannerCacheImage
