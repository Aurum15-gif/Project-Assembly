import ProjectAssembly.BootCacheUcEndpoints

namespace ProjectAssembly.BootCacheUcPatReturn

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeStack
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootCacheCr0Width (Machine)
open ProjectAssembly.BootCachePat (signedTarget MsrRead)

def listing : List (List Nat) :=
  [[0xb9, 0x77, 0x02, 0x00, 0x00],
   [0x0f, 0x32],
   [0x48, 0xc1, 0xe2, 0x20],
   [0x48, 0x09, 0xd0],
   [0x48, 0x3b, 0x43, 0x20],
   [0x75, 0x2d],
   [0x89, 0xc2],
   [0x81, 0xe2, 0xff, 0x00, 0x00, 0x00],
   [0x83, 0xfa, 0x06],
   [0x75, 0x20],
   [0x48, 0xc1, 0xe8, 0x18],
   [0x25, 0xff, 0x00, 0x00, 0x00],
   [0x83, 0xf8, 0x00],
   [0x75, 0x20],
   [0x31, 0xc0],
   [0xeb, 0x21],
   [0xb8, 0x01, 0x00, 0x00, 0x00],
   [0xeb, 0x1a],
   [0xb8, 0x08, 0x00, 0x00, 0x00],
   [0xeb, 0x13],
   [0xb8, 0x0a, 0x00, 0x00, 0x00],
   [0xeb, 0x0c],
   [0xb8, 0x05, 0x00, 0x00, 0x00],
   [0xeb, 0x05],
   [0xb8, 0x0b, 0x00, 0x00, 0x00],
   [0x41, 0x5f],
   [0x41, 0x5e],
   [0x41, 0x5d],
   [0x41, 0x5c],
   [0x5d],
   [0x5b],
   [0xc3]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheUcPatReturn.hex") := by decide +kernel

theorem image_length : image.length = 95 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 201

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 20) (byte 19) 256,
    signedTarget (p + 33) (byte 32) 256,
    signedTarget (p + 47) (byte 46) 256,
    signedTarget (p + 51) (byte 50) 256,
    signedTarget (p + 58) (byte 57) 256,
    signedTarget (p + 65) (byte 64) 256,
    signedTarget (p + 72) (byte 71) 256,
    signedTarget (p + 79) (byte 78) 256]

structure Layout where
  inputError : Nat
  flagsError : Nat
  ledger : Nat
  overflow : Nat
  notUC : Nat
  ret : Nat

def expectedTargets (l : Layout) : List Nat :=
  [l.ledger, l.ledger, l.notUC] ++ List.replicate 5 l.ret

def entries (entry : Nat) (l : Layout) : Prop :=
  start entry + 51 = l.inputError ∧ start entry + 58 = l.flagsError ∧
  start entry + 65 = l.ledger ∧ start entry + 72 = l.overflow ∧
  start entry + 79 = l.notUC ∧ start entry + 84 = l.ret

instance (entry : Nat) (l : Layout) : Decidable (entries entry l) := by
  unfold entries
  infer_instance

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 95 = image
  targetsMatch : destinations entry = expectedTargets l
  entryMatch : entries entry l

theorem destination_fixture :
    destinations 0x3138c = expectedTargets ⟨0x31488, 0x3148f, 0x31496, 0x3149d, 0x314a4, 0x314a9⟩ := by
  decide +kernel

structure Operands where
  msr : Nat
  highShift : Nat
  patOffset : Nat
  lowMask : Nat
  requiredWB : Nat
  selectedShift : Nat
  selectedMask : Nat
  requiredUC : Nat
  inputCode : Nat
  flagsCode : Nat
  ledgerCode : Nat
  overflowCode : Nat
  notUCCode : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨dword 1, byte 10, byte 17, dword 24, byte 30, byte 36, dword 38, byte 44,
    dword 52, dword 59, dword 66, dword 73, dword 80⟩

def specOperands : Operands := ⟨631, 32, 32, 255, 6, 24, 255, 0, 1, 8, 10, 5, 11⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

def highWord (o : Operands) (v : MsrRead) : Nat :=
  v.high.val <<< (o.highShift % 64)
def fullWord (o : Operands) (v : MsrRead) : Nat :=
  v.low.val ||| highWord o v
def captured (o : Operands) (s : Machine) : Nat :=
  readLE s.frame.mem (s.frame.regs.rbx + o.patOffset) 8
def lowType (o : Operands) (v : MsrRead) : Nat :=
  (fullWord o v % (2^32)) &&& o.lowMask
def selectedType (o : Operands) (v : MsrRead) : Nat :=
  ((fullWord o v >>> (o.selectedShift % 64)) % (2^32)) &&& o.selectedMask

def patState (s : Machine) (o : Operands) (a d : Nat) : Machine :=
  ⟨{ s.frame with rax := a }, o.msr, d, s.r10, s.r11⟩

/-- The hardware reply must be from the decoded RDMSR selector.
The full word is compared first, then PAT[0] and PAT[3]. Unlike the
WB routine this UC path does not scan every PAT entry or MTRR range. -/
def patRun (o : Operands) (l : Layout) (s : Machine) (v : MsrRead) : Nat × Machine :=
  if fullWord o v ≠ captured o s then
    (l.ledger, patState s o (fullWord o v) (highWord o v))
  else if lowType o v ≠ o.requiredWB then
    (l.ledger, patState s o (fullWord o v) (lowType o v))
  else if selectedType o v ≠ o.requiredUC then
    (l.notUC, patState s o (selectedType o v) (lowType o v))
  else (l.ret, patState s o 0 (lowType o v))

theorem rejects_snapshot (l : Layout) (s : Machine) (v : MsrRead)
    (bad : fullWord specOperands v ≠ captured specOperands s) :
    patRun specOperands l s v =
      (l.ledger, patState s specOperands (fullWord specOperands v) (highWord specOperands v)) := by
  simp only [patRun, ite_eq_left bad]

theorem rejects_pat0 (l : Layout) (s : Machine) (v : MsrRead)
    (same : fullWord specOperands v = captured specOperands s)
    (bad : lowType specOperands v ≠ 6) :
    patRun specOperands l s v =
      (l.ledger, patState s specOperands (fullWord specOperands v) (lowType specOperands v)) := by
  have h : ¬ fullWord specOperands v ≠ captured specOperands s := fun n => n same
  have b : lowType specOperands v ≠ specOperands.requiredWB := bad
  simp only [patRun, ite_eq_right h, ite_eq_left b]

theorem rejects_pat3 (l : Layout) (s : Machine) (v : MsrRead)
    (same : fullWord specOperands v = captured specOperands s)
    (wb : lowType specOperands v = 6) (bad : selectedType specOperands v ≠ 0) :
    patRun specOperands l s v =
      (l.notUC, patState s specOperands (selectedType specOperands v) (lowType specOperands v)) := by
  have h : ¬ fullWord specOperands v ≠ captured specOperands s := fun n => n same
  have w : ¬ lowType specOperands v ≠ specOperands.requiredWB := fun n => n wb
  have b : selectedType specOperands v ≠ specOperands.requiredUC := bad
  simp only [patRun, ite_eq_right h, ite_eq_right w, ite_eq_left b]

theorem accepts (l : Layout) (s : Machine) (v : MsrRead)
    (same : fullWord specOperands v = captured specOperands s)
    (wb : lowType specOperands v = 6) (uc : selectedType specOperands v = 0) :
    patRun specOperands l s v = (l.ret, patState s specOperands 0 (lowType specOperands v)) := by
  have h : ¬ fullWord specOperands v ≠ captured specOperands s := fun n => n same
  have w : ¬ lowType specOperands v ≠ specOperands.requiredWB := fun n => n wb
  have u : ¬ selectedType specOperands v ≠ specOperands.requiredUC := fun n => n uc
  simp only [patRun, ite_eq_right h, ite_eq_right w, ite_eq_right u]

def Preserved (out : Nat × Machine) (s : Machine) : Prop :=
  out.2.frame.mem = s.frame.mem ∧ out.2.frame.rsp = s.frame.rsp ∧
    out.2.frame.regs = s.frame.regs

theorem pat_preserves (s : Machine) (o : Operands) (pc a d : Nat) :
    Preserved (pc, patState s o a d) s := ⟨rfl, rfl, rfl⟩

theorem preserves_if (p : Prop) [Decidable p] (a b : Nat × Machine) (s : Machine)
    (ha : Preserved a s) (hb : Preserved b s) : Preserved (if p then a else b) s := by
  by_cases h : p
  · rw [ite_eq_left h]; exact ha
  · rw [ite_eq_right h]; exact hb

set_option maxHeartbeats 1000000 in
theorem pat_preserves_frame (o : Operands) (l : Layout) (s : Machine) (v : MsrRead) :
    Preserved (patRun o l s v) s := by
  unfold patRun
  apply preserves_if
  · exact pat_preserves _ _ _ _ _
  · apply preserves_if
    · exact pat_preserves _ _ _ _ _
    · apply preserves_if <;> exact pat_preserves _ _ _ _ _

def code (o : Operands) (offset rax : Nat) : Option Nat :=
  if offset = 51 then some o.inputCode
  else if offset = 58 then some o.flagsCode
  else if offset = 65 then some o.ledgerCode
  else if offset = 72 then some o.overflowCode
  else if offset = 79 then some o.notUCCode
  else if offset = 84 then some rax
  else none

theorem error_codes (rax : Nat) :
    code specOperands 51 rax = some 1 ∧ code specOperands 58 rax = some 8 ∧
    code specOperands 65 rax = some 10 ∧ code specOperands 72 rax = some 5 ∧
    code specOperands 79 rax = some 11 ∧ code specOperands 84 rax = some rax :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- UC has no local stack slot. Subtract eight only in the abstract
restoreWords input, to match its existing eight-byte local-slot model.
No actual SUB instruction is implied. -/
def restore (m : ByteMemory) (rsp : Nat) : ReturnState :=
  restoreWords (wordView m) (rsp - 8)

theorem restore_saved (before middle : ByteMemory) (sp : Nat) (regs : SavedRegisters)
    (room : 56 ≤ sp) (align : sp % 8 = 0) (width : SavedWidth regs)
    (preserved : PreservesFrame (wordView (saveBytes before sp regs)) (wordView middle) sp) :
    restore middle (sp - 48) = ⟨sp + 8, readLE before sp 8, regs⟩ := by
  have view : PreservesFrame (saveWords (wordView before) sp regs) (wordView middle) sp := by
    intro a low high aligned
    rw [preserved a low high aligned]
    exact saveBytes_view before sp regs room align width a aligned
  have eq := restore_preserved (saveWords (wordView before) sp regs) (wordView middle)
    sp room align view
  rw [restore_savedWords (wordView before) sp regs room] at eq
  have stack : sp - 48 - 8 = sp - 56 := by omega
  change restoreWords (wordView middle) (sp - 48 - 8) = _
  rw [stack]
  exact eq

structure Result where
  rax : Nat
  returned : ReturnState
  mem : ByteMemory

def dispatch (o : Operands) (offset rax rsp : Nat) (m : ByteMemory) : Option Result :=
  (code o offset rax).map (fun value => ⟨value, restore m rsp, m⟩)

def certified (kernel : List Nat) (entry : Nat) (l : Layout) : Prop :=
  (kernel.drop (start entry)).take 95 = image ∧
  destinations entry = expectedTargets l ∧ entries entry l

instance (kernel : List Nat) (entry : Nat) (l : Layout) : Decidable (certified kernel entry l) := by
  unfold certified
  infer_instance

theorem linked_certified {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) : certified kernel entry l :=
  ⟨linked.bytes, linked.targetsMatch, linked.entryMatch⟩

def linkedPat (kernel : List Nat) (entry : Nat) (l : Layout) (s : Machine)
    (v : MsrRead) : Option (Nat × Machine) :=
  if certified kernel entry l then some (patRun decodedOperands l s v) else none

theorem linked_pat_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (s : Machine) (v : MsrRead) :
    linkedPat kernel entry l s v = some (patRun specOperands l s v) := by
  rw [linkedPat, ite_eq_left (linked_certified linked), operands_match]

def linkedDispatch (kernel : List Nat) (entry : Nat) (l : Layout)
    (offset rax rsp : Nat) (m : ByteMemory) : Option Result :=
  if certified kernel entry l then dispatch decodedOperands offset rax rsp m else none

theorem linked_dispatch_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (offset rax rsp : Nat) (m : ByteMemory) :
    linkedDispatch kernel entry l offset rax rsp m = dispatch specOperands offset rax rsp m := by
  rw [linkedDispatch, ite_eq_left (linked_certified linked), operands_match]

theorem linked_restores {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (offset rax value : Nat)
    (before middle : ByteMemory) (sp : Nat) (regs : SavedRegisters)
    (room : 56 ≤ sp) (align : sp % 8 = 0) (width : SavedWidth regs)
    (preserved : PreservesFrame (wordView (saveBytes before sp regs)) (wordView middle) sp)
    (selected : code specOperands offset rax = some value) :
    linkedDispatch kernel entry l offset rax (sp - 48) middle =
      some ⟨value, ⟨sp + 8, readLE before sp 8, regs⟩, middle⟩ := by
  rw [linked_dispatch_refines linked, dispatch, selected]
  change some (Result.mk value (restore middle (sp - 48)) middle) = _
  rw [restore_saved before middle sp regs room align width preserved]

end ProjectAssembly.BootCacheUcPatReturn
