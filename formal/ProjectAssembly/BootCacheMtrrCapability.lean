import ProjectAssembly.BootCachePat

namespace ProjectAssembly.BootCacheMtrrCapability

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootCacheCr0Width (Machine)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x48, 0x8b, 0x43, 0x30],
   [0x48, 0x89, 0xc1],
   [0x48, 0x81, 0xe1, 0x00, 0xf3, 0xff, 0xff],
   [0x48, 0x85, 0xc9],
   [0x0f, 0x85, 0x93, 0x02, 0x00, 0x00],
   [0x48, 0xa9, 0x00, 0x08, 0x00, 0x00],
   [0x0f, 0x84, 0x87, 0x02, 0x00, 0x00],
   [0x48, 0x0f, 0xba, 0xe0, 0x0a],
   [0x0f, 0x92, 0xc1],
   [0x0f, 0xb6, 0xc9],
   [0xf7, 0x03, 0x04, 0x00, 0x00, 0x00],
   [0x0f, 0x95, 0xc2],
   [0x0f, 0xb6, 0xd2],
   [0x39, 0xd1],
   [0x0f, 0x85, 0x68, 0x02, 0x00, 0x00],
   [0x48, 0x8b, 0x43, 0x28],
   [0x89, 0xc1],
   [0x81, 0xe1, 0xff, 0x00, 0x00, 0x00],
   [0x3b, 0x4b, 0x0c],
   [0x0f, 0x85, 0x53, 0x02, 0x00, 0x00],
   [0x48, 0x0f, 0xba, 0xe0, 0x08],
   [0x0f, 0x92, 0xc1],
   [0x0f, 0xb6, 0xc9],
   [0xf7, 0x03, 0x04, 0x00, 0x00, 0x00],
   [0x0f, 0x95, 0xc2],
   [0x0f, 0xb6, 0xd2],
   [0x39, 0xd1],
   [0x0f, 0x85, 0x34, 0x02, 0x00, 0x00],
   [0x48, 0x0f, 0xba, 0xe0, 0x0a],
   [0x0f, 0x92, 0xc1],
   [0x0f, 0xb6, 0xc9],
   [0xf7, 0x03, 0x10, 0x00, 0x00, 0x00],
   [0x0f, 0x95, 0xc2],
   [0x0f, 0xb6, 0xd2],
   [0x39, 0xd1],
   [0x0f, 0x85, 0x15, 0x02, 0x00, 0x00],
   [0x8b, 0x43, 0x30],
   [0x25, 0xff, 0x00, 0x00, 0x00],
   [0x83, 0xf8, 0x00],
   [0x74, 0x1c],
   [0x83, 0xf8, 0x01],
   [0x0f, 0x84, 0xe4, 0x01, 0x00, 0x00],
   [0x83, 0xf8, 0x04],
   [0x74, 0x0e],
   [0x83, 0xf8, 0x05],
   [0x74, 0x09],
   [0x83, 0xf8, 0x06],
   [0x0f, 0x85, 0xec, 0x01, 0x00, 0x00]]

def wcListing : List (List Nat) :=
  [[0xf7, 0x03, 0x10, 0x00, 0x00, 0x00],
   [0x74, 0x13],
   [0xe9, 0x22, 0xfe, 0xff, 0xff]]

def image := listing.flatten
def wcImage := wcListing.flatten

theorem certificate_matches :
    String.ofList ((listing ++ wcListing).flatMap BootSection.renderLine) =
      (include_str "BootCacheMtrrCapability.hex") := by decide +kernel

theorem lengths : image.length = 190 ∧ wcImage.length = 13 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def wcByte (p : Nat) : Nat := (wcImage[p]?).getD 0
def wcDword (p : Nat) : Nat :=
  wcByte p + 256 * wcByte (p + 1) + 65536 * wcByte (p + 2) + 16777216 * wcByte (p + 3)

def start (entry : Nat) : Nat := entry + 328

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 23) (dword 19) (2^32),
    signedTarget (p + 35) (dword 31) (2^32),
    signedTarget (p + 66) (dword 62) (2^32),
    signedTarget (p + 87) (dword 83) (2^32),
    signedTarget (p + 118) (dword 114) (2^32),
    signedTarget (p + 149) (dword 145) (2^32),
    signedTarget (p + 162) (byte 161) 256,
    signedTarget (p + 171) (dword 167) (2^32),
    signedTarget (p + 176) (byte 175) 256,
    signedTarget (p + 181) (byte 180) 256,
    signedTarget (p + 190) (dword 186) (2^32)]

def wcDestinations (wc : Nat) : List Nat :=
  [signedTarget (wc + 8) (wcByte 7) 256,
    signedTarget (wc + 13) (wcDword 9) (2^32)]

structure Layout where
  ledger : Nat
  wc : Nat
  ready : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.ledger, l.ledger, l.ledger, l.ledger, l.ledger, l.ledger,
    l.ready, l.wc, l.ready, l.ready, l.ledger]

def layoutValid (entry : Nat) (l : Layout) : Prop :=
  destinations entry = expectedTargets l ∧
  wcDestinations l.wc = [l.ledger, l.ready] ∧ start entry + 190 = l.ready

instance (entry : Nat) (l : Layout) : Decidable (layoutValid entry l) := by
  unfold layoutValid
  infer_instance

theorem destination_fixture :
    layoutValid 0x30f78 ⟨0x3136a, 0x3134f, 0x3117e⟩ := by decide +kernel

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 190 = image
  wcBytes : (kernel.drop l.wc).take 13 = wcImage
  layout : layoutValid entry l

/-- REX.W AND imm32 sign-extends the immediate to 64 bits. -/
def signExtend32 (n : Nat) : Nat :=
  if n < 2^31 then n else n + (2^64 - 2^32)

structure Operands where
  defOffset : Nat
  reservedMask : Nat
  enableMask : Nat
  defFixedBit : Nat
  defFixedMask : Nat
  capOffset : Nat
  countMask : Nat
  countOffset : Nat
  capFixedBit : Nat
  capFixedMask : Nat
  capWCBit : Nat
  capWCMask : Nat
  defLowOffset : Nat
  typeMask : Nat
  uc : Nat
  wc : Nat
  wt : Nat
  wp : Nat
  wb : Nat
  wcMask : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨byte 3, signExtend32 (dword 10), dword 25, byte 39, dword 48,
    byte 69, dword 74, byte 80, byte 91, dword 100, byte 122, dword 131,
    byte 151, dword 153, byte 159, byte 164, byte 173, byte 178,
    byte 183, wcDword 2⟩

def specOperands : Operands :=
  ⟨48, 0xfffffffffffff300, 2048, 10, 4, 40, 255, 12, 8, 4,
    10, 16, 48, 255, 0, 1, 4, 5, 6, 16⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

def readField (s : Machine) (offset size : Nat) : Nat :=
  readLE s.frame.mem (s.frame.regs.rbx + offset) size

def defaultWord (o : Operands) (s : Machine) : Nat := readField s o.defOffset 8
def capWord (o : Operands) (s : Machine) : Nat := readField s o.capOffset 8
def flags (s : Machine) : Nat := readField s 0 4
def bit (v index : Nat) : Nat := (v >>> index) &&& 1
def flag (v mask : Nat) : Nat := if (v &&& mask) = 0 then 0 else 1

def reserved (o : Operands) (s : Machine) : Nat := defaultWord o s &&& o.reservedMask
def enabled (o : Operands) (s : Machine) : Nat := defaultWord o s &&& o.enableMask
def defFixed (o : Operands) (s : Machine) : Nat := bit (defaultWord o s) o.defFixedBit
def defFixedFlag (o : Operands) (s : Machine) : Nat := flag (flags s) o.defFixedMask
def capCount (o : Operands) (s : Machine) : Nat := capWord o s &&& o.countMask
def count (o : Operands) (s : Machine) : Nat := readField s o.countOffset 4
def capFixed (o : Operands) (s : Machine) : Nat := bit (capWord o s) o.capFixedBit
def capFixedFlag (o : Operands) (s : Machine) : Nat := flag (flags s) o.capFixedMask
def capWC (o : Operands) (s : Machine) : Nat := bit (capWord o s) o.capWCBit
def capWCFlag (o : Operands) (s : Machine) : Nat := flag (flags s) o.capWCMask
def defaultType (o : Operands) (s : Machine) : Nat :=
  readField s o.defLowOffset 4 &&& o.typeMask

def wcEnabled (o : Operands) (s : Machine) : Prop := (flags s &&& o.wcMask) ≠ 0
instance (o : Operands) (s : Machine) : Decidable (wcEnabled o s) := by
  unfold wcEnabled
  infer_instance

def plainType (o : Operands) (s : Machine) : Prop :=
  defaultType o s = o.uc ∨ defaultType o s = o.wt ∨
    defaultType o s = o.wp ∨ defaultType o s = o.wb
instance (o : Operands) (s : Machine) : Decidable (plainType o s) := by
  unfold plainType
  infer_instance

/-- The grouped states track the written registers at each guard.
BT/SETcc/MOVZX yields an exact zero or one, not a stale upper byte.
All memory reads share the mapped, stable input snapshot. -/
def state (s : Machine) (a c d : Nat) : Machine :=
  ⟨{ s.frame with rax := a }, c, d, s.r10, s.r11⟩
def reservedState (o : Operands) (s : Machine) : Machine :=
  state s (defaultWord o s) (reserved o s) s.rdx
def defFixedState (o : Operands) (s : Machine) : Machine :=
  state s (defaultWord o s) (defFixed o s) (defFixedFlag o s)
def countState (o : Operands) (s : Machine) : Machine :=
  state s (capWord o s) (capCount o s) (defFixedFlag o s)
def capFixedState (o : Operands) (s : Machine) : Machine :=
  state s (capWord o s) (capFixed o s) (capFixedFlag o s)
def capWCState (o : Operands) (s : Machine) : Machine :=
  state s (capWord o s) (capWC o s) (capWCFlag o s)
def typeState (o : Operands) (s : Machine) : Machine :=
  state s (defaultType o s) (capWC o s) (capWCFlag o s)

/-- Default WC follows the separately bound branch and must have the
WC flag; UC, WT, WP and WB do not take that additional test. -/
def typeAccept (o : Operands) (s : Machine) : Prop :=
  if defaultType o s = o.wc then wcEnabled o s else plainType o s

instance (o : Operands) (s : Machine) : Decidable (typeAccept o s) := by
  unfold typeAccept
  infer_instance

def run (o : Operands) (l : Layout) (s : Machine) : Nat × Machine :=
  if reserved o s ≠ 0 then (l.ledger, reservedState o s)
  else if enabled o s = 0 then (l.ledger, reservedState o s)
  else if defFixed o s ≠ defFixedFlag o s then (l.ledger, defFixedState o s)
  else if capCount o s ≠ count o s then (l.ledger, countState o s)
  else if capFixed o s ≠ capFixedFlag o s then (l.ledger, capFixedState o s)
  else if capWC o s ≠ capWCFlag o s then (l.ledger, capWCState o s)
  else if defaultType o s = o.uc then (l.ready, typeState o s)
  else if defaultType o s = o.wc then
    if wcEnabled o s then (l.ready, typeState o s) else (l.ledger, typeState o s)
  else if defaultType o s = o.wt then (l.ready, typeState o s)
  else if defaultType o s = o.wp then (l.ready, typeState o s)
  else if defaultType o s = o.wb then (l.ready, typeState o s)
  else (l.ledger, typeState o s)

structure MetadataValid (o : Operands) (s : Machine) : Prop where
  reservedClear : reserved o s = 0
  enabledSet : enabled o s ≠ 0
  defFixedMatch : defFixed o s = defFixedFlag o s
  countMatch : capCount o s = count o s
  capFixedMatch : capFixed o s = capFixedFlag o s
  wcMatch : capWC o s = capWCFlag o s

theorem rejects_reserved (l : Layout) (s : Machine)
    (bad : reserved specOperands s ≠ 0) :
    run specOperands l s = (l.ledger, reservedState specOperands s) := by
  simp only [run, ite_eq_left bad]

theorem rejects_disabled (l : Layout) (s : Machine)
    (clear : reserved specOperands s = 0) (bad : enabled specOperands s = 0) :
    run specOperands l s = (l.ledger, reservedState specOperands s) := by
  simp [run, clear, bad]

theorem rejects_def_fixed (l : Layout) (s : Machine)
    (clear : reserved specOperands s = 0) (en : enabled specOperands s ≠ 0)
    (bad : defFixed specOperands s ≠ defFixedFlag specOperands s) :
    run specOperands l s = (l.ledger, defFixedState specOperands s) := by
  simp [run, clear, en, bad]

theorem rejects_count (l : Layout) (s : Machine)
    (clear : reserved specOperands s = 0) (en : enabled specOperands s ≠ 0)
    (fixed : defFixed specOperands s = defFixedFlag specOperands s)
    (bad : capCount specOperands s ≠ count specOperands s) :
    run specOperands l s = (l.ledger, countState specOperands s) := by
  simp [run, clear, en, fixed, bad]

theorem rejects_cap_fixed (l : Layout) (s : Machine)
    (clear : reserved specOperands s = 0) (en : enabled specOperands s ≠ 0)
    (fixed : defFixed specOperands s = defFixedFlag specOperands s)
    (cnt : capCount specOperands s = count specOperands s)
    (bad : capFixed specOperands s ≠ capFixedFlag specOperands s) :
    run specOperands l s = (l.ledger, capFixedState specOperands s) := by
  simp [run, clear, en, fixed, cnt, bad]

theorem rejects_cap_wc (l : Layout) (s : Machine)
    (clear : reserved specOperands s = 0) (en : enabled specOperands s ≠ 0)
    (fixed : defFixed specOperands s = defFixedFlag specOperands s)
    (cnt : capCount specOperands s = count specOperands s)
    (cap : capFixed specOperands s = capFixedFlag specOperands s)
    (bad : capWC specOperands s ≠ capWCFlag specOperands s) :
    run specOperands l s = (l.ledger, capWCState specOperands s) := by
  simp [run, clear, en, fixed, cnt, cap, bad]

theorem type_result (l : Layout) (s : Machine)
    (v : MetadataValid specOperands s) :
    run specOperands l s =
      (if typeAccept specOperands s then l.ready else l.ledger,
        typeState specOperands s) := by
  obtain ⟨clear, en, df, cnt, cf, wc⟩ := v
  have notClear : ¬ reserved specOperands s ≠ 0 := fun h => h clear
  have notDf : ¬ defFixed specOperands s ≠ defFixedFlag specOperands s := fun h => h df
  have notCnt : ¬ capCount specOperands s ≠ count specOperands s := fun h => h cnt
  have notCf : ¬ capFixed specOperands s ≠ capFixedFlag specOperands s := fun h => h cf
  have notWc : ¬ capWC specOperands s ≠ capWCFlag specOperands s := fun h => h wc
  simp only [run, ite_eq_right notClear, ite_eq_right en, ite_eq_right notDf,
    ite_eq_right notCnt, ite_eq_right notCf, ite_eq_right notWc]
  have distinct : specOperands.uc ≠ specOperands.wc := by decide
  by_cases hu : defaultType specOperands s = specOperands.uc
  · have hn : defaultType specOperands s ≠ specOperands.wc := by
      intro h
      exact distinct (hu.symm.trans h)
    have accepted : typeAccept specOperands s := by
      unfold typeAccept
      rw [ite_eq_right hn]
      exact Or.inl hu
    rw [ite_eq_left hu, ite_eq_left accepted]
  · by_cases hw : defaultType specOperands s = specOperands.wc
    · rw [ite_eq_right hu, ite_eq_left hw]
      by_cases flagOK : wcEnabled specOperands s
      · have accepted : typeAccept specOperands s := by
          unfold typeAccept
          rw [ite_eq_left hw]
          exact flagOK
        rw [ite_eq_left flagOK, ite_eq_left accepted]
      · have rejected : ¬ typeAccept specOperands s := by
          unfold typeAccept
          rw [ite_eq_left hw]
          exact flagOK
        rw [ite_eq_right flagOK, ite_eq_right rejected]
    · rw [ite_eq_right hu, ite_eq_right hw]
      by_cases ht : defaultType specOperands s = specOperands.wt
      · have accepted : typeAccept specOperands s := by
          unfold typeAccept
          rw [ite_eq_right hw]
          exact Or.inr (Or.inl ht)
        rw [ite_eq_left ht, ite_eq_left accepted]
      · rw [ite_eq_right ht]
        by_cases hp : defaultType specOperands s = specOperands.wp
        · have accepted : typeAccept specOperands s := by
            unfold typeAccept
            rw [ite_eq_right hw]
            exact Or.inr (Or.inr (Or.inl hp))
          rw [ite_eq_left hp, ite_eq_left accepted]
        · rw [ite_eq_right hp]
          by_cases hb : defaultType specOperands s = specOperands.wb
          · have accepted : typeAccept specOperands s := by
              unfold typeAccept
              rw [ite_eq_right hw]
              exact Or.inr (Or.inr (Or.inr hb))
            rw [ite_eq_left hb, ite_eq_left accepted]
          · have rejected : ¬ typeAccept specOperands s := by
              unfold typeAccept
              rw [ite_eq_right hw]
              intro h
              rcases h with h | h | h | h
              · exact hu h
              · exact ht h
              · exact hp h
              · exact hb h
            rw [ite_eq_right hb, ite_eq_right rejected]

theorem accepts (l : Layout) (s : Machine)
    (v : MetadataValid specOperands s) (ty : typeAccept specOperands s) :
    run specOperands l s = (l.ready, typeState specOperands s) := by
  rw [type_result l s v, ite_eq_left ty]

theorem rejects_type (l : Layout) (s : Machine)
    (v : MetadataValid specOperands s) (ty : ¬ typeAccept specOperands s) :
    run specOperands l s = (l.ledger, typeState specOperands s) := by
  rw [type_result l s v, ite_eq_right ty]

theorem wc_requires_flag (s : Machine)
    (wc : defaultType specOperands s = specOperands.wc) :
    typeAccept specOperands s ↔ wcEnabled specOperands s := by
  simp only [typeAccept, ite_eq_left wc]

def FramePreserved (out : Nat × Machine) (s : Machine) : Prop :=
  out.2.frame.mem = s.frame.mem ∧ out.2.frame.rsp = s.frame.rsp ∧
    out.2.frame.regs = s.frame.regs

theorem framePreserved_if (p : Prop) [Decidable p] (a b : Nat × Machine)
    (s : Machine) (ha : FramePreserved a s) (hb : FramePreserved b s) :
    FramePreserved (if p then a else b) s := by
  by_cases h : p
  · rw [ite_eq_left h]
    exact ha
  · rw [ite_eq_right h]
    exact hb

theorem state_preserves (s : Machine) (pc a c d : Nat) :
    FramePreserved (pc, state s a c d) s :=
  ⟨rfl, rfl, rfl⟩

set_option maxHeartbeats 1000000 in
theorem preserves_frame (o : Operands) (l : Layout) (s : Machine) :
    (run o l s).2.frame.mem = s.frame.mem ∧
    (run o l s).2.frame.rsp = s.frame.rsp ∧
    (run o l s).2.frame.regs = s.frame.regs := by
  change FramePreserved (run o l s) s
  unfold run
  apply framePreserved_if
  · exact state_preserves _ _ _ _ _
  · apply framePreserved_if
    · exact state_preserves _ _ _ _ _
    · apply framePreserved_if
      · exact state_preserves _ _ _ _ _
      · apply framePreserved_if
        · exact state_preserves _ _ _ _ _
        · apply framePreserved_if
          · exact state_preserves _ _ _ _ _
          · apply framePreserved_if
            · exact state_preserves _ _ _ _ _
            · apply framePreserved_if
              · exact state_preserves _ _ _ _ _
              · apply framePreserved_if
                · apply framePreserved_if
                  · exact state_preserves _ _ _ _ _
                  · exact state_preserves _ _ _ _ _
                · apply framePreserved_if
                  · exact state_preserves _ _ _ _ _
                  · apply framePreserved_if
                    · exact state_preserves _ _ _ _ _
                    · apply framePreserved_if
                      · exact state_preserves _ _ _ _ _
                      · exact state_preserves _ _ _ _ _

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout) (s : Machine) :
    Option (Nat × Machine) :=
  if (kernel.drop (start entry)).take 190 = image ∧
    (kernel.drop l.wc).take 13 = wcImage ∧ layoutValid entry l then
    some (run decodedOperands l s)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : Machine) :
    linkedRun kernel entry l s = some (run specOperands l s) := by
  have h : (kernel.drop (start entry)).take 190 = image ∧
      (kernel.drop l.wc).take 13 = wcImage ∧ layoutValid entry l :=
    ⟨linked.bytes, linked.wcBytes, linked.layout⟩
  rw [linkedRun, ite_eq_left h, operands_match]

end ProjectAssembly.BootCacheMtrrCapability
