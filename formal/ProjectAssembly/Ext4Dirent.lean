import ProjectAssembly.Ext4Reclaim

namespace ProjectAssembly.Ext4

abbrev Ext4Bytes := Array (Fin 256)

def byteAt (bytes : Ext4Bytes) (index : Nat) : Nat :=
  (bytes.getD index 0).val

def readLE16 (bytes : Ext4Bytes) (offset : Nat) : Nat :=
  byteAt bytes offset + 256 * byteAt bytes (offset + 1)

def readLE32 (bytes : Ext4Bytes) (offset : Nat) : Nat :=
  byteAt bytes offset +
  256 * byteAt bytes (offset + 1) +
  65536 * byteAt bytes (offset + 2) +
  16777216 * byteAt bytes (offset + 3)

/-- Every name byte must be neither NUL nor slash. -/
def nameBytesValid (bytes : Ext4Bytes) (start length : Nat) : Bool :=
  (List.range length).all fun index =>
    let value := byteAt bytes (start + index)
    value != 0 && value != 47

def remainingInBlock (directorySize blockSize offset : Nat) : Nat :=
  min (directorySize - offset) (blockSize - offset % blockSize)

structure DirectoryRecord where
  offset : Nat
  inode : Nat
  recLen : Nat
  nameLen : Nat
  fileType : Nat
  deriving DecidableEq, Repr

/--
The legacy checksum-tail exception is the ext4 fake deleted dirent
(inode=0, rec_len=12, name_len=0, file_type=0xDE) at the end of a block.
-/
def legacyChecksumTail (bytes : Ext4Bytes) (offset remaining : Nat) : Bool :=
  readLE32 bytes offset == 0 &&
  readLE16 bytes (offset + 4) == 12 &&
  byteAt bytes (offset + 6) == 0 &&
  byteAt bytes (offset + 7) == 0xDE &&
  remaining == 12

def recordNameLength (bytes : Ext4Bytes) (offset : Nat)
    (hasFiletype : Bool) (remaining : Nat) : Nat :=
  let low := byteAt bytes (offset + 6)
  let high := byteAt bytes (offset + 7)
  if hasFiletype then low
  else if legacyChecksumTail bytes offset remaining then 0
  else low + 256 * high

def recordFileType (bytes : Ext4Bytes) (offset : Nat) (hasFiletype : Bool) : Nat :=
  if hasFiletype then byteAt bytes (offset + 7) else 0

/--
The exact per-record validity predicate used by the byte-level model of
ext4_validate_directory. Block and directory bounds are both represented by
remainingInBlock; active entries additionally validate inode, type, and name.
-/
def directoryRecordValid (bytes : Ext4Bytes)
    (directorySize blockSize inodeCount : Nat) (hasFiletype : Bool)
    (record : DirectoryRecord) : Prop :=
  record.offset % 4 = 0 ∧
  8 ≤ record.recLen ∧
  record.recLen % 4 = 0 ∧
  record.recLen ≤ remainingInBlock directorySize blockSize record.offset ∧
  record.nameLen ≤ 255 ∧
  record.nameLen + 8 ≤ record.recLen ∧
  (if hasFiletype then True else record.fileType = 0) ∧
  (if record.inode = 0 then True else
    (record.inode ≤ inodeCount ∧
     record.fileType ≤ 7 ∧
     record.nameLen > 0 ∧
     nameBytesValid bytes (record.offset + 8) record.nameLen = true))

/-- Boolean executable form of the record-validation predicate. -/
def directoryRecordValidB (bytes : Ext4Bytes)
    (directorySize blockSize inodeCount : Nat) (hasFiletype : Bool)
    (record : DirectoryRecord) : Bool :=
  decide (record.offset % 4 = 0) &&
  decide (8 ≤ record.recLen) &&
  decide (record.recLen % 4 = 0) &&
  decide (record.recLen ≤ remainingInBlock directorySize blockSize record.offset) &&
  decide (record.nameLen ≤ 255) &&
  decide (record.nameLen + 8 ≤ record.recLen) &&
  (if hasFiletype then true else decide (record.fileType = 0)) &&
  (if record.inode == 0 then true else
    decide (record.inode ≤ inodeCount) &&
    decide (record.fileType ≤ 7) &&
    decide (record.nameLen > 0) &&
    nameBytesValid bytes (record.offset + 8) record.nameLen)

theorem directoryRecordValidB_eq_true_iff
    (bytes : Ext4Bytes) (directorySize blockSize inodeCount : Nat)
    (hasFiletype : Bool) (record : DirectoryRecord) :
    directoryRecordValidB bytes directorySize blockSize inodeCount hasFiletype record = true
      ↔ directoryRecordValid bytes directorySize blockSize inodeCount hasFiletype record := by
  cases hasFiletype <;> by_cases hInode : record.inode = 0 <;>
    simp [directoryRecordValidB, directoryRecordValid, hInode,
      and_assoc, and_left_comm, and_comm]

/-- Parse one record header at a reachable directory-record boundary. -/
def parseDirentAt (bytes : Ext4Bytes)
    (directorySize blockSize inodeCount : Nat) (hasFiletype : Bool)
    (offset : Nat) : Option DirectoryRecord :=
  let remaining := remainingInBlock directorySize blockSize offset
  let record : DirectoryRecord := {
    offset := offset
    inode := readLE32 bytes offset
    recLen := readLE16 bytes (offset + 4)
    nameLen := recordNameLength bytes offset hasFiletype remaining
    fileType := recordFileType bytes offset hasFiletype
  }
  if directoryRecordValidB bytes directorySize blockSize inodeCount hasFiletype record then
    some record
  else
    none

theorem parseDirentAt_sound
    (bytes : Ext4Bytes) (directorySize blockSize inodeCount : Nat)
    (hasFiletype : Bool) (offset : Nat) {record : DirectoryRecord}
    (h : parseDirentAt bytes directorySize blockSize inodeCount hasFiletype offset =
      some record) :
    directoryRecordValid bytes directorySize blockSize inodeCount hasFiletype record := by
  unfold parseDirentAt at h
  simp at h
  rcases h with ⟨hValid, rfl⟩
  exact (directoryRecordValidB_eq_true_iff bytes directorySize blockSize inodeCount
    hasFiletype _).1 hValid

theorem parseDirentAt_offset
    (bytes : Ext4Bytes) (directorySize blockSize inodeCount : Nat)
    (hasFiletype : Bool) (offset : Nat) {record : DirectoryRecord}
    (h : parseDirentAt bytes directorySize blockSize inodeCount hasFiletype offset =
      some record) :
    record.offset = offset := by
  unfold parseDirentAt at h
  simp at h
  rcases h with ⟨_, rfl⟩
  rfl

/-- Fuel-bounded parser. Any malformed later record invalidates the whole scan. -/
def parseDirentsFuel (fuel : Nat) (bytes : Ext4Bytes)
    (directorySize blockSize inodeCount : Nat) (hasFiletype : Bool)
    (offset : Nat) : Option (List DirectoryRecord) :=
  match fuel with
  | 0 => if offset = directorySize then some [] else none
  | fuel + 1 =>
      if offset = directorySize then some []
      else if offset > directorySize then none
      else
        match parseDirentAt bytes directorySize blockSize inodeCount hasFiletype offset with
        | none => none
        | some record =>
            match parseDirentsFuel fuel bytes directorySize blockSize inodeCount
                hasFiletype (offset + record.recLen) with
            | none => none
            | some rest => some (record :: rest)

/-- The returned records form a contiguous partition from offset to directorySize. -/
def RecordsCover (directorySize offset : Nat) : List DirectoryRecord → Prop
  | [] => offset = directorySize
  | record :: rest =>
      record.offset = offset ∧
      RecordsCover directorySize (offset + record.recLen) rest

theorem parseDirentsFuel_covers
    (bytes : Ext4Bytes) (directorySize blockSize inodeCount : Nat)
    (hasFiletype : Bool) :
    ∀ fuel offset rows,
      parseDirentsFuel fuel bytes directorySize blockSize inodeCount hasFiletype offset =
        some rows →
      RecordsCover directorySize offset rows := by
  intro fuel
  induction fuel with
  | zero =>
      intro offset rows h
      simp [parseDirentsFuel] at h
      rcases h with ⟨hEnd, rfl⟩
      simp [RecordsCover, hEnd]
  | succ fuel ih =>
      intro offset rows h
      by_cases hEnd : offset = directorySize
      · simp [parseDirentsFuel, hEnd] at h
        cases h
        simp [RecordsCover, hEnd]
      · by_cases hPast : offset > directorySize
        · simp [parseDirentsFuel, hEnd, hPast] at h
        · have hBefore : offset < directorySize := by omega
          simp [parseDirentsFuel, hEnd, hPast] at h
          cases hParse : parseDirentAt bytes directorySize blockSize inodeCount
              hasFiletype offset with
          | none =>
              simp [hParse] at h
          | some record =>
              simp [hParse] at h
              cases hRest : parseDirentsFuel fuel bytes directorySize blockSize
                  inodeCount hasFiletype (offset + record.recLen) with
              | none =>
                  simp [hRest] at h
              | some rest =>
                  simp [hRest] at h
                  cases h
                  constructor
                  · exact parseDirentAt_offset bytes directorySize blockSize inodeCount
                      hasFiletype offset hParse
                  · exact ih _ _ hRest

theorem parseDirentsFuel_records_valid
    (bytes : Ext4Bytes) (directorySize blockSize inodeCount : Nat)
    (hasFiletype : Bool) :
    ∀ fuel offset rows,
      parseDirentsFuel fuel bytes directorySize blockSize inodeCount hasFiletype offset =
        some rows →
      ∀ record, record ∈ rows →
        directoryRecordValid bytes directorySize blockSize inodeCount hasFiletype record := by
  intro fuel
  induction fuel with
  | zero =>
      intro offset rows h record hMem
      simp [parseDirentsFuel] at h
      rcases h with ⟨_, rfl⟩
      simp at hMem
  | succ fuel ih =>
      intro offset rows h record hMem
      by_cases hEnd : offset = directorySize
      · simp [parseDirentsFuel, hEnd] at h
        cases h
        simp at hMem
      · by_cases hPast : offset > directorySize
        · simp [parseDirentsFuel, hEnd, hPast] at h
        · have hBefore : offset < directorySize := by omega
          simp [parseDirentsFuel, hEnd, hPast] at h
          cases hParse : parseDirentAt bytes directorySize blockSize inodeCount
              hasFiletype offset with
          | none =>
              simp [hParse] at h
          | some first =>
              simp [hParse] at h
              cases hRest : parseDirentsFuel fuel bytes directorySize blockSize
                  inodeCount hasFiletype (offset + first.recLen) with
              | none =>
                  simp [hRest] at h
              | some rest =>
                  simp [hRest] at h
                  cases h
                  simp at hMem
                  rcases hMem with rfl | hMem
                  · exact parseDirentAt_sound bytes directorySize blockSize inodeCount
                      hasFiletype offset hParse
                  · exact ih _ _ hRest record hMem

def supportedDirectoryBlockSize (blockSize : Nat) : Bool :=
  blockSize == 1024 || blockSize == 2048 || blockSize == 4096

/-- Complete byte-level directory parser, with the 4 MiB metadata bound. -/
def parseDirectory (bytes : Ext4Bytes)
    (directorySize blockSize inodeCount : Nat) (hasFiletype : Bool) :
    Option (List DirectoryRecord) :=
  if supportedDirectoryBlockSize blockSize &&
      decide (directorySize ≤ bytes.size) &&
      decide (directorySize ≤ 4194304) &&
      decide (inodeCount ≤ 0xFFFFFFFF) then
    parseDirentsFuel (directorySize + 1) bytes directorySize blockSize inodeCount hasFiletype 0
  else
    none

theorem parseDirectory_covers
    (bytes : Ext4Bytes) (directorySize blockSize inodeCount : Nat)
    (hasFiletype : Bool) {rows : List DirectoryRecord}
    (h : parseDirectory bytes directorySize blockSize inodeCount hasFiletype = some rows) :
    RecordsCover directorySize 0 rows := by
  unfold parseDirectory at h
  split at h
  · exact parseDirentsFuel_covers bytes directorySize blockSize inodeCount hasFiletype
      (directorySize + 1) 0 rows h
  · cases h

theorem parseDirectory_records_valid
    (bytes : Ext4Bytes) (directorySize blockSize inodeCount : Nat)
    (hasFiletype : Bool) {rows : List DirectoryRecord}
    (h : parseDirectory bytes directorySize blockSize inodeCount hasFiletype = some rows) :
    ∀ record, record ∈ rows →
      directoryRecordValid bytes directorySize blockSize inodeCount hasFiletype record := by
  unfold parseDirectory at h
  split at h
  · exact parseDirentsFuel_records_valid bytes directorySize blockSize inodeCount hasFiletype
      (directorySize + 1) 0 rows h
  · cases h

/-- A cursor is valid only at a record boundary or exactly at end-of-directory. -/
def cursorIsBoundary (cursor directorySize : Nat) (rows : List DirectoryRecord) : Bool :=
  cursor == directorySize || rows.any (fun record => record.offset == cursor)

/-- Native validator result: 0 valid cursor, 1 malformed/invalid input, 2 bad cursor. -/
def validateDirectory (bytes : Ext4Bytes)
    (directorySize blockSize inodeCount : Nat) (hasFiletype : Bool)
    (cursor : Nat) : Nat :=
  match parseDirectory bytes directorySize blockSize inodeCount hasFiletype with
  | none => 1
  | some rows => if cursorIsBoundary cursor directorySize rows then 0 else 2

theorem malformedDirectory_fails_closed
    (bytes : Ext4Bytes) (directorySize blockSize inodeCount : Nat)
    (hasFiletype : Bool) (cursor : Nat)
    (h : parseDirectory bytes directorySize blockSize inodeCount hasFiletype = none) :
    validateDirectory bytes directorySize blockSize inodeCount hasFiletype cursor = 1 := by
  simp [validateDirectory, h]

theorem validDirectory_cursor_accepted
    (bytes : Ext4Bytes) (directorySize blockSize inodeCount : Nat)
    (hasFiletype : Bool) (cursor : Nat) (rows : List DirectoryRecord)
    (hParse : parseDirectory bytes directorySize blockSize inodeCount hasFiletype = some rows)
    (hCursor : cursorIsBoundary cursor directorySize rows = true) :
    validateDirectory bytes directorySize blockSize inodeCount hasFiletype cursor = 0 := by
  simp [validateDirectory, hParse, hCursor]

theorem validDirectory_bad_cursor_rejected
    (bytes : Ext4Bytes) (directorySize blockSize inodeCount : Nat)
    (hasFiletype : Bool) (cursor : Nat) (rows : List DirectoryRecord)
    (hParse : parseDirectory bytes directorySize blockSize inodeCount hasFiletype = some rows)
    (hCursor : cursorIsBoundary cursor directorySize rows = false) :
    validateDirectory bytes directorySize blockSize inodeCount hasFiletype cursor = 2 := by
  simp [validateDirectory, hParse, hCursor]

def parsedReferenceCount (target : Nat) (rows : List DirectoryRecord) : Nat :=
  referenceCount target (rows.map DirectoryRecord.inode)

theorem parsedReferenceCount_positive_iff_mem
    (target : Nat) (rows : List DirectoryRecord) :
    0 < parsedReferenceCount target rows ↔
      ∃ record, record ∈ rows ∧ record.inode = target := by
  unfold parsedReferenceCount
  rw [referenceCount_positive_iff_mem]
  simp

/-- Malformed or incomplete scans conservatively report the inode as occupied. -/
def parsedScanResult (complete : Bool) (target : Nat)
    (parsed : Option (List DirectoryRecord)) : Bool :=
  match parsed with
  | none => true
  | some rows => if complete then decide (0 < parsedReferenceCount target rows) else true

theorem parsedScan_incomplete_is_occupied
    (target : Nat) (parsed : Option (List DirectoryRecord)) :
    parsedScanResult false target parsed = true := by
  cases parsed <;> simp [parsedScanResult]

theorem parsedScan_malformed_is_occupied
    (complete : Bool) (target : Nat) :
    parsedScanResult complete target none = true := by
  simp [parsedScanResult]

theorem parsedScan_complete_detects_reference
    (target : Nat) (rows : List DirectoryRecord)
    (h : ∃ record, record ∈ rows ∧ record.inode = target) :
    parsedScanResult true target (some rows) = true := by
  have hPositive : 0 < parsedReferenceCount target rows :=
    (parsedReferenceCount_positive_iff_mem target rows).2 h
  simp [parsedScanResult, hPositive]

theorem parsedScan_complete_proves_absence
    (target : Nat) (rows : List DirectoryRecord)
    (h : ∀ record, record ∈ rows → record.inode ≠ target) :
    parsedScanResult true target (some rows) = false := by
  have hNotPositive : ¬ 0 < parsedReferenceCount target rows := by
    intro hPositive
    rcases (parsedReferenceCount_positive_iff_mem target rows).1 hPositive with
      ⟨record, hMem, hInode⟩
    exact h record hMem hInode
  simp [parsedScanResult, hNotPositive]

end ProjectAssembly.Ext4
