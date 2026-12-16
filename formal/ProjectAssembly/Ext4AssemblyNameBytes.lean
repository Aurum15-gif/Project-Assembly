import ProjectAssembly.Ext4Dirent

namespace ProjectAssembly.Ext4

/--
Fuel-bounded model of the production reverse byte scan. Each iteration
decrements the remaining length and checks the last unvisited byte for NUL
and slash, matching the NASM loop's DEC/CMP/Jcc sequence.
-/
def ext4NameByteScanFuel (bytes : Ext4Bytes)
    (start remaining fuel : Nat) : Bool :=
  match fuel with
  | 0 => remaining == 0
  | fuel + 1 =>
      if remaining == 0 then true
      else
        let value := byteAt bytes (start + (remaining - 1))
        value != 0 && value != 47 &&
          ext4NameByteScanFuel bytes start (remaining - 1) fuel

/-- Recursive reverse-order form of M503's list-based name-byte predicate. -/
def ext4NameBytesValidReverse (bytes : Ext4Bytes)
    (start length : Nat) : Bool :=
  match length with
  | 0 => true
  | length + 1 =>
      let value := byteAt bytes (start + length)
      value != 0 && value != 47 &&
        ext4NameBytesValidReverse bytes start length

theorem ext4NameBytesValidReverse_eq_spec
    (bytes : Ext4Bytes) (start length : Nat) :
    ext4NameBytesValidReverse bytes start length =
      nameBytesValid bytes start length := by
  induction length with
  | zero => simp [ext4NameBytesValidReverse, nameBytesValid]
  | succ length ih =>
      simp [ext4NameBytesValidReverse, nameBytesValid,
        List.range_succ, List.all_append, ih, Bool.and_assoc, Bool.and_left_comm, Bool.and_comm]

theorem ext4NameByteScanFuel_refines
    (bytes : Ext4Bytes) (start remaining fuel : Nat)
    (hFuel : remaining ≤ fuel) :
    ext4NameByteScanFuel bytes start remaining fuel =
      ext4NameBytesValidReverse bytes start remaining := by
  induction remaining generalizing fuel with
  | zero =>
      cases fuel <;> simp [ext4NameByteScanFuel, ext4NameBytesValidReverse]
  | succ remaining ih =>
      cases fuel with
      | zero => omega
      | succ fuel =>
          have hFuel' : remaining ≤ fuel := by omega
          by_cases hZero : byteAt bytes (start + remaining) = 0
          · simp [ext4NameByteScanFuel, ext4NameBytesValidReverse, hZero]
          · by_cases hSlash : byteAt bytes (start + remaining) = 47
            · simp [ext4NameByteScanFuel, ext4NameBytesValidReverse, hSlash]
            · simp [ext4NameByteScanFuel, ext4NameBytesValidReverse,
                ih fuel hFuel']

/--
The complete assembly name validator rejects empty names and otherwise
executes the reverse scan. Under sufficient fuel it is equivalent to the
M503 specification: nonempty and every byte neither NUL nor slash.
-/
def ext4ValidateNameBytesInstructions (bytes : Ext4Bytes)
    (start length fuel : Nat) : Bool :=
  if length == 0 then false
  else ext4NameByteScanFuel bytes start length fuel

theorem ext4ValidateNameBytesInstructions_refines
    (bytes : Ext4Bytes) (start length fuel : Nat)
    (hFuel : length ≤ fuel) :
    ext4ValidateNameBytesInstructions bytes start length fuel =
      (decide (0 < length) && nameBytesValid bytes start length) := by
  by_cases hLength : length = 0
  · simp [ext4ValidateNameBytesInstructions, hLength, nameBytesValid]
  · have hPositive : 0 < length := by omega
    have hScan := ext4NameByteScanFuel_refines bytes start length fuel hFuel
    simp [ext4ValidateNameBytesInstructions, hLength, hPositive, hScan,
      ext4NameBytesValidReverse_eq_spec]

end ProjectAssembly.Ext4
