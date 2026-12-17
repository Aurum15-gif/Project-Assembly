import ProjectAssembly.BootCacheSegmentEntry

namespace ProjectAssembly.BootCacheFixedSelection

open ProjectAssembly.BootRangeBytes
open ProjectAssembly.BootRangeByteStack
open ProjectAssembly.BootCacheSegmentEntry (Frame signExtend32)
open ProjectAssembly.BootCachePat (signedTarget)

def listing : List (List Nat) :=
  [[0x45, 0x31, 0xd2],
   [0x4c, 0x89, 0xe8],
   [0x48, 0xc1, 0xe8, 0x10],
   [0x41, 0x89, 0xc3],
   [0x41, 0x83, 0xe3, 0x07],
   [0x48, 0xff, 0xc0],
   [0x48, 0xc1, 0xe0, 0x10],
   [0x48, 0x89, 0x04, 0x24],
   [0xe9, 0xa4, 0x00, 0x00, 0x00],
   [0x49, 0x81, 0xfd, 0x00, 0x00, 0x0a, 0x00],
   [0x73, 0x2c],
   [0x41, 0xba, 0x01, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xe8],
   [0x48, 0x2d, 0x00, 0x00, 0x08, 0x00],
   [0x49, 0x89, 0xc3],
   [0x48, 0xc1, 0xe8, 0x0e],
   [0x41, 0x89, 0xc3],
   [0x48, 0xff, 0xc0],
   [0x48, 0xc1, 0xe0, 0x0e],
   [0x48, 0x05, 0x00, 0x00, 0x08, 0x00],
   [0x48, 0x89, 0x04, 0x24],
   [0xeb, 0x6f],
   [0x49, 0x81, 0xfd, 0x00, 0x00, 0x0c, 0x00],
   [0x73, 0x29],
   [0x41, 0xba, 0x02, 0x00, 0x00, 0x00],
   [0x4c, 0x89, 0xe8],
   [0x48, 0x2d, 0x00, 0x00, 0x0a, 0x00],
   [0x48, 0xc1, 0xe8, 0x0e],
   [0x41, 0x89, 0xc3],
   [0x48, 0xff, 0xc0],
   [0x48, 0xc1, 0xe0, 0x0e],
   [0x48, 0x05, 0x00, 0x00, 0x0a, 0x00],
   [0x48, 0x89, 0x04, 0x24],
   [0xeb, 0x3d],
   [0x4c, 0x89, 0xe8],
   [0x48, 0x2d, 0x00, 0x00, 0x0c, 0x00],
   [0x49, 0x89, 0xc2],
   [0x48, 0xc1, 0xe8, 0x0f],
   [0x48, 0x83, 0xc0, 0x03],
   [0x41, 0x89, 0xc2],
   [0x4c, 0x89, 0xe8],
   [0x48, 0x2d, 0x00, 0x00, 0x0c, 0x00],
   [0x48, 0xc1, 0xe8, 0x0c],
   [0x83, 0xe0, 0x07],
   [0x41, 0x89, 0xc3],
   [0x4c, 0x89, 0xe8],
   [0x48, 0x25, 0x00, 0xf0, 0xff, 0xff],
   [0x48, 0x05, 0x00, 0x10, 0x00, 0x00],
   [0x48, 0x89, 0x04, 0x24],
   [0x4b, 0x8b, 0x44, 0xd4, 0x38],
   [0x44, 0x89, 0xd9],
   [0xc1, 0xe1, 0x03],
   [0x48, 0xd3, 0xe8],
   [0x25, 0xff, 0x00, 0x00, 0x00],
   [0x48, 0x8b, 0x14, 0x24],
   [0x49, 0x89, 0x16],
   [0xe9, 0xbb, 0x00, 0x00, 0x00]]

def image := listing.flatten

theorem certificate_matches :
    String.ofList (listing.flatMap BootSection.renderLine) =
      (include_str "BootCacheFixedSelection.hex") := by decide +kernel

theorem image_length : image.length = 228 := by decide +kernel

def byte (p : Nat) : Nat := (image[p]?).getD 0
def dword (p : Nat) : Nat :=
  byte p + 256 * byte (p + 1) + 65536 * byte (p + 2) + 16777216 * byte (p + 3)

def start (entry : Nat) : Nat := entry + 87

def destinations (entry : Nat) : List Nat :=
  let p := start entry
  [signedTarget (p + 33) (dword 29) (2^32),
    signedTarget (p + 42) (byte 41) 256,
    signedTarget (p + 86) (byte 85) 256,
    signedTarget (p + 95) (byte 94) 256,
    signedTarget (p + 136) (byte 135) 256,
    signedTarget (p + 228) (dword 224) (2^32)]

structure Layout where
  ret : Nat
  variableEntry : Nat

def expectedTargets (entry : Nat) (l : Layout) : List Nat :=
  let p := start entry
  [p + 197, p + 86, p + 197, p + 136, p + 197, l.ret]

structure Linked (kernel : List Nat) (entry : Nat) (l : Layout) : Prop where
  bytes : (kernel.drop (start entry)).take 228 = image
  targetsMatch : destinations entry = expectedTargets entry l
  variableEntry : start entry + 228 = l.variableEntry

theorem destination_fixture :
    destinations 0x3083e = expectedTargets 0x3083e ⟨0x30a34, 0x30979⟩ := by decide +kernel

structure Operands where
  shift64 : Nat
  mask64 : Nat
  nextShift64 : Nat
  limit640 : Nat
  reg512 : Nat
  base512 : Nat
  shift512 : Nat
  nextShift512 : Nat
  add512 : Nat
  limit768 : Nat
  reg640 : Nat
  base640 : Nat
  shift640 : Nat
  nextShift640 : Nat
  add640 : Nat
  base768 : Nat
  regShift768 : Nat
  regBase768 : Nat
  slotBase768 : Nat
  slotShift768 : Nat
  slotMask768 : Nat
  pageMask : Nat
  step768 : Nat
  fixedOffset : Nat
  stride : Nat
  extractShift : Nat
  typeMask : Nat
  deriving DecidableEq, Repr

def decodedOperands : Operands :=
  ⟨byte 9, byte 16, byte 23, dword 36, dword 44, dword 53, byte 63, byte 73, dword 76, dword 89, dword 97, dword 106, byte 113, byte 123, dword 126, dword 141, byte 151, byte 155, dword 164, byte 171, byte 174, dword 183, dword 189, byte 201, 2 ^ (byte 200 / 64), byte 207, dword 212⟩

def specOperands : Operands :=
  ⟨16, 7, 16, 655360, 1, 524288, 14, 14, 524288, 786432, 2, 655360, 14, 14, 655360, 786432, 15, 3, 786432, 12, 7, 4294963200, 4096, 56, 8, 3, 255⟩

theorem operands_match : decodedOperands = specOperands := by decide +kernel

structure Selection where
  reg : Nat
  slot : Nat
  next : Nat
  deriving DecidableEq, Repr

/-- The fixed branches execute only for addresses below 1 MiB. The
quotients fit in DWORDs; the immediate shifts have no truncation on
this domain. The corrected AND retains the byte index, and the
common extraction is the only scaling by eight. -/
def select64 (o : Operands) (a : Nat) : Selection :=
  let q := a / 2 ^ (o.shift64 % 64)
  ⟨0, q &&& o.mask64, (q + 1) * 2 ^ (o.nextShift64 % 64)⟩

def select512 (o : Operands) (a : Nat) : Selection :=
  let q := (a - o.base512) / 2 ^ (o.shift512 % 64)
  ⟨o.reg512, q, o.add512 + (q + 1) * 2 ^ (o.nextShift512 % 64)⟩

def select640 (o : Operands) (a : Nat) : Selection :=
  let q := (a - o.base640) / 2 ^ (o.shift640 % 64)
  ⟨o.reg640, q, o.add640 + (q + 1) * 2 ^ (o.nextShift640 % 64)⟩

def select768 (o : Operands) (a : Nat) : Selection :=
  ⟨o.regBase768 + (a - o.base768) / 2 ^ (o.regShift768 % 64),
    ((a - o.slotBase768) / 2 ^ (o.slotShift768 % 64)) &&& o.slotMask768,
    (a &&& signExtend32 o.pageMask) + o.step768⟩

def select (o : Operands) (a : Nat) : Selection :=
  if a < BootCacheSegmentEntry.specOperands.firstLimit then select64 o a
  else if a < o.limit640 then select512 o a
  else if a < o.limit768 then select640 o a
  else select768 o a

theorem slot64_exact (a : Nat) (inside : a < 524288) :
    (select64 specOperands a).slot = a / 65536 := by
  have small : a / 65536 < 8 := by omega
  change (a / 65536) &&& (2^3 - 1) = a / 65536
  rw [Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt small]

theorem fixed64_geometry (a : Nat) (inside : a < 524288) :
    (select64 specOperands a).reg = 0 ∧ (select64 specOperands a).slot < 8 ∧
    a < (select64 specOperands a).next ∧ (select64 specOperands a).next ≤ 524288 := by
  rw [slot64_exact a inside]
  change 0 = 0 ∧ a / 65536 < 8 ∧ a < (a / 65536 + 1) * 65536 ∧
    (a / 65536 + 1) * 65536 ≤ 524288
  omega

theorem fixed512_geometry (a : Nat) (lo : 524288 ≤ a) (hi : a < 655360) :
    (select512 specOperands a).reg = 1 ∧ (select512 specOperands a).slot < 8 ∧
    a < (select512 specOperands a).next ∧ (select512 specOperands a).next ≤ 655360 := by
  change 1 = 1 ∧ (a - 524288) / 16384 < 8 ∧
    a < 524288 + ((a - 524288) / 16384 + 1) * 16384 ∧
    524288 + ((a - 524288) / 16384 + 1) * 16384 ≤ 655360
  omega

theorem fixed640_geometry (a : Nat) (lo : 655360 ≤ a) (hi : a < 786432) :
    (select640 specOperands a).reg = 2 ∧ (select640 specOperands a).slot < 8 ∧
    a < (select640 specOperands a).next ∧ (select640 specOperands a).next ≤ 786432 := by
  change 2 = 2 ∧ (a - 655360) / 16384 < 8 ∧
    a < 655360 + ((a - 655360) / 16384 + 1) * 16384 ∧
    655360 + ((a - 655360) / 16384 + 1) * 16384 ≤ 786432
  omega

theorem fixed768_index (a : Nat) (lo : 786432 ≤ a) (hi : a < 1048576) :
    3 ≤ (select768 specOperands a).reg ∧ (select768 specOperands a).reg < 11 ∧
    (select768 specOperands a).slot < 8 := by
  have slot : (select768 specOperands a).slot = ((a - 786432) / 4096) % 8 := by
    change ((a - 786432) / 4096) &&& (2^3 - 1) = _
    exact Nat.and_two_pow_sub_one_eq_mod _ 3
  rw [slot]
  change 3 ≤ 3 + (a - 786432) / 32768 ∧ 3 + (a - 786432) / 32768 < 11 ∧
    ((a - 786432) / 4096) % 8 < 8
  omega

/-- The high mask itself is retained in the model. Its equivalence
to flooring to a page boundary is an explicit remaining bit-semantics
premise, rather than silently replacing the decoded AND. -/
theorem fixed768_boundary (a : Nat) (hi : a < 1048576)
    (aligned : a &&& signExtend32 specOperands.pageMask = a / 4096 * 4096) :
    a < (select768 specOperands a).next ∧ (select768 specOperands a).next ≤ 1048576 := by
  change a < (a &&& signExtend32 specOperands.pageMask) + 4096 ∧
    (a &&& signExtend32 specOperands.pageMask) + 4096 ≤ 1048576
  rw [aligned]
  omega

theorem low_selection (a : Nat) (inside : a < 524288) :
    select specOperands a = select64 specOperands a := by
  have h : a < BootCacheSegmentEntry.specOperands.firstLimit := inside
  simp only [select, ite_eq_left h]

def shiftCount (o : Operands) (sel : Selection) : Nat :=
  (sel.slot * 2 ^ (o.extractShift % 32)) % (2^32)

theorem exact_shift (sel : Selection) (small : sel.slot < 8) :
    shiftCount specOperands sel = 8 * sel.slot ∧ shiftCount specOperands sel < 64 := by
  change (sel.slot * 8) % (2^32) = 8 * sel.slot ∧ (sel.slot * 8) % (2^32) < 64
  rw [Nat.mod_eq_of_lt (show sel.slot * 8 < 2^32 by omega)]
  omega

theorem corrected_low_shift (a : Nat) (inside : a < 524288) :
    shiftCount specOperands (select specOperands a) = 8 * (a / 65536) := by
  rw [low_selection a inside]
  have small := (fixed64_geometry a inside).2.1
  rw [(exact_shift _ small).1, slot64_exact a inside]

def localWrite (f : Frame) (sel : Selection) : ByteMemory :=
  writeLE f.mem f.rsp 8 sel.next

def wordAddress (o : Operands) (f : Frame) (sel : Selection) : Nat :=
  f.regs.r12 + o.fixedOffset + o.stride * sel.reg

def typeValue (o : Operands) (f : Frame) (sel : Selection) : Nat :=
  let w := readLE (localWrite f sel) (wordAddress o f sel) 8
  ((w >>> (shiftCount o sel % 64)) % (2^32)) &&& o.typeMask

def nextValue (f : Frame) (sel : Selection) : Nat :=
  readLE (localWrite f sel) f.rsp 8

def outputWrite (f : Frame) (sel : Selection) : ByteMemory :=
  writeLE (localWrite f sel) f.regs.r14 8 (nextValue f sel)

structure Result where
  target : Nat
  frame : Frame
  rcx : Nat
  rdx : Nat
  r10 : Nat
  r11 : Nat

/-- Model the actual read order, including the possibility that the
local boundary store aliases the captured fixed word. A valid caller
supplies separate mapped addresses and a writable NEXT slot. -/
def run (o : Operands) (l : Layout) (f : Frame) : Result :=
  let sel := select o f.regs.r13
  ⟨l.ret, { f with rax := typeValue o f sel, mem := outputWrite f sel },
    shiftCount o sel, nextValue f sel, sel.reg, sel.slot⟩

theorem next_exact (f : Frame) (sel : Selection) (width : sel.next < 2^64) :
    nextValue f sel = sel.next := by
  change readLE (writeLE f.mem f.rsp 8 sel.next) f.rsp 8 = sel.next
  exact readLE_writeLE _ _ _ _ width

theorem output_exact (f : Frame) (sel : Selection) (width : sel.next < 2^64) :
    readLE (outputWrite f sel) f.regs.r14 8 = sel.next := by
  unfold outputWrite
  rw [next_exact f sel width]
  exact readLE_writeLE _ _ _ _ width

theorem write_outside (f : Frame) (sel : Selection) (a : Nat)
    (localSep : a < f.rsp ∨ f.rsp + 8 ≤ a)
    (outputSep : a < f.regs.r14 ∨ f.regs.r14 + 8 ≤ a) :
    outputWrite f sel a = f.mem a := by
  unfold outputWrite localWrite
  rw [writeLE_outside _ _ _ _ _ outputSep, writeLE_outside _ _ _ _ _ localSep]

theorem fixed_word_inside (sel : Selection) (regBound : sel.reg < 11) :
    56 + 8 * sel.reg + 8 ≤ 152 := by omega

theorem typeValue_snapshot (f : Frame) (sel : Selection) (small : sel.slot < 8)
    (separate : wordAddress specOperands f sel + 8 ≤ f.rsp ∨
      f.rsp + 8 ≤ wordAddress specOperands f sel) :
    typeValue specOperands f sel =
      ((readLE f.mem (wordAddress specOperands f sel) 8 >>> (8 * sel.slot)) % (2^32)) &&& 255 := by
  have same : readLE (localWrite f sel) (wordAddress specOperands f sel) 8 =
      readLE f.mem (wordAddress specOperands f sel) 8 := by
    apply readLE_congr
    intro a lo hi
    exact writeLE_outside _ _ _ _ _ (by omega)
  obtain ⟨eq, bound⟩ := exact_shift sel small
  change ((readLE (localWrite f sel) (wordAddress specOperands f sel) 8 >>>
    (shiftCount specOperands sel % 64)) % (2^32)) &&& 255 = _
  rw [same, Nat.mod_eq_of_lt bound, eq]

def linkedRun (kernel : List Nat) (entry : Nat) (l : Layout) (f : Frame) : Option Result :=
  if (kernel.drop (start entry)).take 228 = image ∧
    destinations entry = expectedTargets entry l ∧ start entry + 228 = l.variableEntry ∧
    f.regs.r13 < 1048576 then some (run decodedOperands l f)
  else none

theorem linked_refines {kernel : List Nat} {entry : Nat} {l : Layout}
    (linked : Linked kernel entry l) (f : Frame) (inside : f.regs.r13 < 1048576) :
    linkedRun kernel entry l f = some (run specOperands l f) := by
  have h : (kernel.drop (start entry)).take 228 = image ∧
    destinations entry = expectedTargets entry l ∧ start entry + 228 = l.variableEntry ∧
    f.regs.r13 < 1048576 :=
    ⟨linked.bytes, linked.targetsMatch, linked.variableEntry, inside⟩
  rw [linkedRun, ite_eq_left h, operands_match]

end ProjectAssembly.BootCacheFixedSelection
