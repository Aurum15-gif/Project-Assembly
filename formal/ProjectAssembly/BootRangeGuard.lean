import ProjectAssembly.BootRange

namespace ProjectAssembly.BootRangeGuard

open ProjectAssembly.Ext4
open ProjectAssembly.BootRange

/-- Entry through the cache-valid boundary, and the pre-frame rejection
MOV/RET. The linked publication module certifies the other error handlers. -/
def guardListing : List (List Nat) :=
  [[0x48, 0x85, 0xff],
   [0x0f, 0x84, 0x7b, 0x01, 0x00, 0x00],
   [0x48, 0xf7, 0xc7, 0x07, 0x00, 0x00, 0x00],
   [0x0f, 0x85, 0x6e, 0x01, 0x00, 0x00],
   [0x53],
   [0x55],
   [0x41, 0x54],
   [0x41, 0x55],
   [0x41, 0x56],
   [0x41, 0x57],
   [0x48, 0x83, 0xec, 0x08],
   [0x48, 0x89, 0xfb],
   [0x49, 0x89, 0xf4],
   [0x49, 0x89, 0xd5],
   [0x41, 0x89, 0xce],
   [0x45, 0x89, 0xc7],
   [0x49, 0xf7, 0xc4, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0x14, 0x01, 0x00, 0x00],
   [0x49, 0xf7, 0xc5, 0xff, 0x0f, 0x00, 0x00],
   [0x0f, 0x85, 0x07, 0x01, 0x00, 0x00],
   [0x4d, 0x85, 0xed],
   [0x0f, 0x84, 0xfe, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xe0],
   [0x4c, 0x01, 0xe8],
   [0x0f, 0x82, 0xf9, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x6b, 0x18],
   [0x48, 0x85, 0xed],
   [0x0f, 0x84, 0xf3, 0x00, 0x00, 0x00],
   [0x8b, 0x4d, 0x30],
   [0x83, 0xf9, 0x20],
   [0x0f, 0x82, 0xe7, 0x00, 0x00, 0x00],
   [0x83, 0xf9, 0x34],
   [0x0f, 0x87, 0xde, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xe2],
   [0x48, 0xd3, 0xea],
   [0x48, 0x85, 0xd2],
   [0x0f, 0x85, 0xcf, 0x00, 0x00, 0x00],
   [0x48, 0x89, 0xc2],
   [0x48, 0xff, 0xca],
   [0x8b, 0x4d, 0x30],
   [0x48, 0xd3, 0xea],
   [0x48, 0x85, 0xd2],
   [0x0f, 0x85, 0xba, 0x00, 0x00, 0x00],
   [0x48, 0x89, 0xc2],
   [0x48, 0xff, 0xca],
   [0x8b, 0x4d, 0x34],
   [0x83, 0xf9, 0x30],
   [0x74, 0x09],
   [0x83, 0xf9, 0x39],
   [0x0f, 0x85, 0xa3, 0x00, 0x00, 0x00],
   [0xb9, 0x40, 0x00, 0x00, 0x00],
   [0x2b, 0x4d, 0x34],
   [0x4c, 0x89, 0xe2],
   [0x48, 0x89, 0xd6],
   [0x48, 0xd3, 0xe2],
   [0x48, 0xd3, 0xfa],
   [0x48, 0x39, 0xf2],
   [0x0f, 0x85, 0x8d, 0x00, 0x00, 0x00],
   [0x48, 0x89, 0xc2],
   [0x48, 0xff, 0xca],
   [0x48, 0x89, 0xd6],
   [0x48, 0xd3, 0xe2],
   [0x48, 0xd3, 0xfa],
   [0x48, 0x39, 0xf2],
   [0x75, 0x79],
   [0x44, 0x89, 0xf0],
   [0x83, 0xe0, 0xca],
   [0x75, 0x5c],
   [0x44, 0x89, 0xf0],
   [0x83, 0xe0, 0x30],
   [0x83, 0xf8, 0x00],
   [0x74, 0x05],
   [0x83, 0xf8, 0x30],
   [0x75, 0x4c]]

def earlyListing : List (List Nat) :=
  [[0xb8, 0x01, 0x00, 0x00, 0x00],
   [0xc3]]

def guardImage := guardListing.flatten
def earlyImage := earlyListing.flatten

theorem certificate_matches :
    String.ofList ((guardListing ++ earlyListing).flatMap BootSection.renderLine) =
      (include_str "BootRangeGuard.hex") := by decide +kernel

theorem window_lengths : guardImage.length = 264 ∧ earlyImage.length = 6 := by
  decide +kernel

structure Linked (kernel : List Nat) (entry : Nat) : Prop where
  guardBytes : (kernel.drop entry).take 264 = guardImage
  earlyBytes : (kernel.drop (entry + 0x184)).take 6 = earlyImage

/-- Values read from the stable, mapped context and target paging info.
Physical and virtual widths are the actual DWORD load values. -/
structure GuardContext where
  contextPointer : Nat
  pagingPointer : Nat
  physicalBits : Nat
  virtualBits : Nat

inductive GuardResult where
  | earlyInput
  | reject (status : Nat)
  | ready
  deriving DecidableEq, Repr

/-- SHL then SAR with count 64-v, for the checked widths 48 and 57:
retain v low bits and extend their sign bit to 64 bits. -/
def canonicalRoundTrip (v x : Nat) : Nat :=
  let low := x % 2 ^ v
  if low < 2 ^ (v - 1) then low else word64Modulus - 2 ^ v + low

theorem canonicalRoundTrip_low (v x : Nat) (width : v = 48 ∨ v = 57)
    (low : x < 2 ^ (v - 1)) : canonicalRoundTrip v x = x := by
  have full : x < 2 ^ v := by
    rcases width with w | w
    · rw [w] at low ⊢
      change x < 140737488355328 at low
      change x < 281474976710656
      omega
    · rw [w] at low ⊢
      change x < 72057594037927936 at low
      change x < 144115188075855872
      omega
  unfold canonicalRoundTrip
  rw [Nat.mod_eq_of_lt full, ite_eq_left low]

/-- Modeled ordered entry checks, from the null/alignment TESTs to the
cache-valid branch. Width-valid register inputs and readable stable
context loads are premises. Stack and register saves are not modeled.
For valid physical widths SHR CL is unsigned division by 2^p; the
two sign-extension comparisons use the checked virtual width. Flags
are the saved low DWORD (R14D). -/
def executeGuard (ctx : GuardContext) (row : RangeRow) : GuardResult :=
  if ctx.contextPointer = 0 ∨ ctx.contextPointer % 8 ≠ 0 then .earlyInput
  else if row.base % 4096 ≠ 0 ∨ row.length % 4096 ≠ 0 ∨ row.length = 0 then .reject 1
  else if word64Modulus ≤ row.base + row.length then .reject 8
  else if ctx.pagingPointer = 0 ∨ ctx.physicalBits < 32 ∨ 52 < ctx.physicalBits then .reject 2
  else if row.base / 2 ^ ctx.physicalBits ≠ 0 ∨
      (row.base + row.length - 1) / 2 ^ ctx.physicalBits ≠ 0 then .reject 2
  else if ¬ (ctx.virtualBits = 48 ∨ ctx.virtualBits = 57) then .reject 2
  else if canonicalRoundTrip ctx.virtualBits row.base ≠ row.base ∨
      canonicalRoundTrip ctx.virtualBits (row.base + row.length - 1) ≠
        row.base + row.length - 1 then .reject 7
  else if row.flags &&& 0xffffffca ≠ 0 then .reject 1
  else if row.flags &&& 0x30 = 0 ∨ row.flags &&& 0x30 = 0x30 then .ready
  else .reject 1

def linkedGuard (kernel : List Nat) (entry : Nat) (ctx : GuardContext)
    (row : RangeRow) : Option GuardResult :=
  if (kernel.drop entry).take 264 = guardImage ∧
      (kernel.drop (entry + 0x184)).take 6 = earlyImage then
    some (executeGuard ctx row)
  else none

theorem linkedGuard_eq {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (ctx : GuardContext) (row : RangeRow) :
    linkedGuard kernel entry ctx row = some (executeGuard ctx row) := by
  simp [linkedGuard, linked.guardBytes, linked.earlyBytes]

theorem executeGuard_early (ctx : GuardContext) (row : RangeRow)
    (bad : ctx.contextPointer = 0 ∨ ctx.contextPointer % 8 ≠ 0) :
    executeGuard ctx row = .earlyInput := by
  simp [executeGuard, bad]

theorem executeGuard_overflow (ctx : GuardContext) (row : RangeRow)
    (ctxOK : ¬ (ctx.contextPointer = 0 ∨ ctx.contextPointer % 8 ≠ 0))
    (shapeOK : ¬ (row.base % 4096 ≠ 0 ∨ row.length % 4096 ≠ 0 ∨ row.length = 0))
    (wrap : word64Modulus ≤ row.base + row.length) :
    executeGuard ctx row = .reject 8 := by
  simp [executeGuard, ctxOK, shapeOK, wrap]

/-- A nonempty, aligned KDAT range with both endpoint bounds succeeds
through every modeled entry guard. In particular the hardware width
premises suffice for both SHR tests and both SHL/SAR comparisons. -/
theorem linkedKdatGuard_ready {kernel : List Nat} {entry : Nat}
    (linked : Linked kernel entry) (ctx : GuardContext) (lo hi : Nat)
    (ctxPtr : ctx.contextPointer ≠ 0) (ctxAlign : ctx.contextPointer % 8 = 0)
    (paging : ctx.pagingPointer ≠ 0)
    (physical : 32 ≤ ctx.physicalBits ∧ ctx.physicalBits ≤ 52)
    (virtual : ctx.virtualBits = 48 ∨ ctx.virtualBits = 57)
    (ordered : lo < hi) (loAlign : lo % 4096 = 0) (hiAlign : hi % 4096 = 0)
    (noWrap : hi < word64Modulus)
    (physicalEnd : hi - 1 < 2 ^ ctx.physicalBits)
    (virtualEnd : hi - 1 < 2 ^ (ctx.virtualBits - 1)) :
    linkedGuard kernel entry ctx ⟨lo, hi - lo, 5, 0x4b444154⟩ =
      some .ready := by
  have lengthAlign : (hi - lo) % 4096 = 0 := by omega
  have lengthNonzero : hi - lo ≠ 0 := by omega
  have sum : lo + (hi - lo) = hi := by omega
  have noCarry : ¬ word64Modulus ≤ hi := by omega
  have lowPhysical : lo < 2 ^ ctx.physicalBits := by omega
  have lowVirtual : lo < 2 ^ (ctx.virtualBits - 1) := by omega
  have pLo := Nat.div_eq_of_lt lowPhysical
  have pHi := Nat.div_eq_of_lt physicalEnd
  have vLo := canonicalRoundTrip_low _ _ virtual lowVirtual
  have vHi := canonicalRoundTrip_low _ _ virtual virtualEnd
  have pMin : ¬ ctx.physicalBits < 32 := by omega
  have pMax : ¬ 52 < ctx.physicalBits := by omega
  rw [linkedGuard_eq linked]
  simp [executeGuard, ctxPtr, ctxAlign, lengthAlign, lengthNonzero,
    loAlign, sum, noCarry, paging, pMin, pMax, pLo, pHi, virtual, vLo, vHi]

/-- Compose the guard and publication models. The linked guard supplies
the boundary, but actual context bytes, saved registers, memory aliasing
and the physical stack/store implementation remain external obligations. -/
def linkedEmit (kernel : List Nat) (entry : Nat) (guardCtx : GuardContext)
    (ctx : Context) (s : PlanState) (row : RangeRow) : Option (Nat × PlanState) := do
  match ← linkedGuard kernel entry guardCtx row with
  | .earlyInput => some (1, s)
  | .reject status => some (status, s)
  | .ready => linkedTail kernel entry ctx s row

theorem linkedEmit_reject (kernel : List Nat) (entry : Nat)
    (guardCtx : GuardContext) (ctx : Context) (s : PlanState) (row : RangeRow)
    (status : Nat) (bad : linkedGuard kernel entry guardCtx row = some (.reject status)) :
    linkedEmit kernel entry guardCtx ctx s row = some (status, s) := by
  simp [linkedEmit, bad]

theorem linkedEmit_ready {kernel : List Nat} {entry sectionEntry : Nat}
    (linked : BootRange.Linked kernel entry sectionEntry)
    (guardCtx : GuardContext) (ctx : Context) (s : PlanState) (row : RangeRow)
    (ready : linkedGuard kernel entry guardCtx row = some .ready)
    (owner : row.owner ≠ 0) (plan : ctx.planPointer ≠ 0) (ranges : ctx.rangesPointer ≠ 0)
    (align : ctx.rangesPointer % 8 = 0)
    (capacity : s.count < ctx.capacity) (limit : s.count < 520) :
    linkedEmit kernel entry guardCtx ctx s row = some (0, publish s row) := by
  simp [linkedEmit, ready, linkedTail_success linked ctx s row owner plan ranges align capacity limit]

end ProjectAssembly.BootRangeGuard
