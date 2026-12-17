import ProjectAssembly.Ext4ValidatorEntry

namespace ProjectAssembly.Ext4.Validator

open ProjectAssembly.Ext4

/-- RET checks the linked instruction bytes just as the ordinary steps do.
Its caller-supplied address abstracts the stack memory read. Unlike the
function-local PCs, the returned PC is a caller address. -/
def linkedReturnAt (kernel : List Nat) (base pc : Nat) (s : GuardState)
    (returnAddress : Nat) : Option (Nat × GuardState) := do
  let line ← fetch pc
  if (kernel.drop (base + pc)).take line.bytes.length = line.bytes then
    executeReturnAt pc s returnAddress
  else none

theorem linkedReturnAt_eq {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (pc : Nat) (s : GuardState)
    (returnAddress : Nat) :
    linkedReturnAt kernel base pc s returnAddress =
      executeReturnAt pc s returnAddress := by
  unfold linkedReturnAt
  cases h : fetch pc with
  | none => simp [executeReturnAt, h]
  | some line => simp [h, linked_fetch linked h]

/-- The successful entry predicate supplies the numeric scan preconditions;
only the buffer correspondence must be supplied by the caller. -/
theorem scanInput_of_entry (m : HeaderMemory) (s : GuardState)
    (hp : s.rdi < word64Modulus) (hs : s.rsi < word64Modulus)
    (accepted : ext4EntryGuard s.rdi s.rsi s.block s.flag = true)
    (buffer : s.rdi = m.base ∧ s.rsi = m.bytes.size) : ScanInput m s := by
  have hb : s.block < word32Modulus := Nat.mod_lt _ (by decide)
  have hf : s.flag < word32Modulus := Nat.mod_lt _ (by decide)
  have h := (ext4EntryGuard_refines _ _ _ _ hp hs hb hf).mp accepted
  have sizes : s.block = 1024 ∨ s.block = 2048 ∨ s.block = 4096 := by
    simpa [supportedDirectoryBlockSize, or_assoc] using h.2.1
  refine ⟨buffer.1, buffer.2, h.2.2, ?_, sizes, ?_⟩
  · rw [← buffer.1, ← buffer.2]
    exact h.1.2.1
  · have := h.1.2.2
    omega

theorem rejectedEntry_status (m : HeaderMemory) (s : GuardState)
    (hp : s.rdi < word64Modulus) (hs : s.rsi < word64Modulus)
    (rejected : ¬ ext4EntryGuard s.rdi s.rsi s.block s.flag = true) :
    validateDirectoryABI m.bytes s.rdi s.rsi s.block s.count s.flag s.r9 = 1 := by
  have hb : s.block < word32Modulus := Nat.mod_lt _ (by decide)
  have hf : s.flag < word32Modulus := Nat.mod_lt _ (by decide)
  have h := ext4ValidatorInstructions_refines m.bytes s.rdi s.rsi s.block
    s.count s.flag s.r9 hp hs hb s.count_lt hf (fun ok => False.elim (rejected ok))
  unfold ext4ValidatorInstructions at h
  rw [ite_eq_right rejected] at h
  exact (Option.some.inj h).symm

/-- All accepted and rejected entry paths reach a certified RET and return
the ABI specification's result with the caller's saved registers intact.
The buffer premise is conditional on accepted input. Real stack memory,
canonical addresses, page mappings and memory stability remain outside
this partial ISA model. -/
theorem linkedValidatorReturn_refines {kernel : List Nat} {base : Nat}
    (linked : Linked kernel base) (m : HeaderMemory) (s : GuardState)
    (returnAddress : Nat) (hp : s.rdi < word64Modulus)
    (hs : s.rsi < word64Modulus) (hStack : 24 ≤ s.rsp)
    (hReturn : s.rsp + 8 < word64Modulus)
    (buffer : ext4EntryGuard s.rdi s.rsi s.block s.flag = true →
      s.rdi = m.base ∧ s.rsi = m.bytes.size) :
    ∃ pc pre t, Trace (linkedStep kernel base m) 0 s pc pre ∧
      linkedReturnAt kernel base pc pre returnAddress = some (returnAddress, t) ∧
      t.rax = validateDirectoryABI m.bytes s.rdi s.rsi s.block s.count s.flag s.r9 ∧
      t.rsp = s.rsp + 8 ∧ t.rbx = s.rbx ∧ t.rbp = s.rbp ∧ t.r12 = s.r12 ∧
      t.saved = s.saved := by
  obtain ⟨ax, cf, zf, entry⟩ := linkedEntryGuards_refines linked m s hp hs
  let mid := s.entryScratch ax cf zf
  have hRsp : s.rsp < word64Modulus := by omega
  by_cases ok : ext4EntryGuard s.rdi s.rsi s.block s.flag = true
  · rw [ite_eq_left ok] at entry
    have inv := scanInput_of_entry m s hp hs ok (buffer ok)
    have midInv : ScanInput m mid :=
      ⟨inv.base, inv.size, inv.small, inv.endAddr, inv.block, inv.flag⟩
    obtain ⟨pre, run, status, rsp, bx, bp, len, frame⟩ :=
      linkedPrologueScanEpilogue_refines linked m mid midInv hRsp hStack
    have hb : s.block < word32Modulus := Nat.mod_lt _ (by decide)
    have hf : s.flag < word32Modulus := Nat.mod_lt _ (by decide)
    have abi := ((ext4EntryGuard_refines _ _ _ _ hp hs hb hf).mp ok).1
    have result : pre.rax =
        validateDirectoryABI m.bytes s.rdi s.rsi s.block s.count s.flag s.r9 := by
      unfold validateDirectoryABI
      rw [ite_eq_left abi]
      have typed : s.typed = (s.flag == 1) := by
        by_cases h : s.flag = 1 <;> simp [GuardState.typed, h]
      rw [← typed]
      exact status
    let t : GuardState := { pre with rsp := incRsp64 pre.rsp }
    refine ⟨0x10f, pre, t, entry.trans run, ?_, result, ?_, bx, bp, len, frame⟩
    · rw [linkedReturnAt_eq linked, executeReturnAt_success]
    · change incRsp64 pre.rsp = s.rsp + 8
      change pre.rsp = s.rsp at rsp
      rw [rsp, incRsp64_of_lt _ hReturn]
  · rw [ite_eq_right ok] at entry
    let pre : GuardState := { mid with rax := 1 }
    have mov : Steps m 0x110 mid 0x115 pre :=
      Trace.single (guardStep m (executeGuardAt_mov_eax_one mid))
    let t : GuardState := { pre with rsp := incRsp64 pre.rsp }
    refine ⟨0x115, pre, t, entry.trans (mov.linked linked), ?_, ?_, ?_,
      rfl, rfl, rfl, rfl⟩
    · rw [linkedReturnAt_eq linked, executeReturnAt_invalid]
    · exact (rejectedEntry_status m s hp hs ok).symm
    · change incRsp64 s.rsp = s.rsp + 8
      exact incRsp64_of_lt _ hReturn

end ProjectAssembly.Ext4.Validator
