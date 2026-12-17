import ProjectAssembly.Ext4ValidatorReturn

namespace ProjectAssembly.Ext4.Validator

open ProjectAssembly.Ext4

/-- Instruction forms for the production original-directory caller and the
stream routine's validator call site. Calls retain their linked rel32 bytes. -/
inductive CallerOp where
  | pushRbx | pushRbp | pushR12 | pushR13 | pushR14 | pushR15 | subRsp32
  | loadBlockSize | storeBlockSize | loadInodeCount | storeInodeCount
  | loadFiletype | storeFiletype | clearReserved | loadCopyBlock
  | storeReadBlock | leaScratch | storeScratch
  | setRdiInode | setRsiName | setEdxNameLength | setRcxRsp | callStream
  | setRdiScratch | setEsiBlock | setEdxBlock | loadEcxInodeCount
  | loadR8Filetype | clearR9 | callValidator
  deriving DecidableEq, Repr

def CallerOp.encode : CallerOp → List Nat
  | .pushRbx => [0x53]
  | .pushRbp => [0x55]
  | .pushR12 => [0x41, 0x54]
  | .pushR13 => [0x41, 0x55]
  | .pushR14 => [0x41, 0x56]
  | .pushR15 => [0x41, 0x57]
  | .subRsp32 => [0x48, 0x83, 0xec, 0x20]
  | .loadBlockSize => [0x41, 0x8b, 0x44, 0x24, 0x10]
  | .storeBlockSize => [0x89, 0x04, 0x24]
  | .loadInodeCount => [0x41, 0x8b, 0x44, 0x24, 0x14]
  | .storeInodeCount => [0x89, 0x44, 0x24, 0x04]
  | .loadFiletype => [0x41, 0x8b, 0x44, 0x24, 0x18]
  | .storeFiletype => [0x89, 0x44, 0x24, 0x08]
  | .clearReserved => [0xc7, 0x44, 0x24, 0x0c, 0x00, 0x00, 0x00, 0x00]
  | .loadCopyBlock => [0x49, 0x8b, 0x44, 0x24, 0x28]
  | .storeReadBlock => [0x48, 0x89, 0x44, 0x24, 0x10]
  | .leaScratch => [0x48, 0x8d, 0x05, 0xbf, 0x09, 0x1d, 0x00]
  | .storeScratch => [0x48, 0x89, 0x44, 0x24, 0x18]
  | .setRdiInode => [0x48, 0x89, 0xdf]
  | .setRsiName => [0x4c, 0x89, 0xf6]
  | .setEdxNameLength => [0x44, 0x89, 0xfa]
  | .setRcxRsp => [0x48, 0x89, 0xe1]
  | .callStream => [0xe8, 0xcf, 0xe7, 0xff, 0xff]
  | .setRdiScratch => [0x4c, 0x89, 0xff]
  | .setEsiBlock => [0x89, 0xee]
  | .setEdxBlock => [0x89, 0xea]
  | .loadEcxInodeCount => [0x41, 0x8b, 0x4e, 0x04]
  | .loadR8Filetype => [0x45, 0x8b, 0x46, 0x08]
  | .clearR9 => [0x45, 0x31, 0xc9]
  | .callValidator => [0xe8, 0xd0, 0xfd, 0xff, 0xff]

def originalFrameOps : List CallerOp :=
  [.pushRbx, .pushR12, .pushR13, .pushR14, .pushR15, .subRsp32]

def originalSetupOps : List CallerOp :=
  [.loadBlockSize, .storeBlockSize, .loadInodeCount, .storeInodeCount,
   .loadFiletype, .storeFiletype, .clearReserved, .loadCopyBlock,
   .storeReadBlock, .leaScratch, .storeScratch, .setRdiInode,
   .setRsiName, .setEdxNameLength, .setRcxRsp, .callStream]

def streamFrameOps : List CallerOp :=
  [.pushRbp, .pushR12, .pushR13, .pushR14, .pushR15, .subRsp32]

def streamSetupOps : List CallerOp :=
  [.setRdiScratch, .setEsiBlock, .setEdxBlock, .loadEcxInodeCount,
   .loadR8Filetype, .clearR9, .callValidator]

def CallerOp.stackDelta : CallerOp → Nat
  | .pushRbx | .pushRbp | .pushR12 | .pushR13 | .pushR14 | .pushR15 => 8
  | .subRsp32 => 32
  | _ => 0

def frameDelta (ops : List CallerOp) : Nat :=
  ops.foldl (fun total op => total + op.stackDelta) 0

theorem originalFrameDelta : frameDelta originalFrameOps = 72 := by decide

theorem streamFrameDelta : frameDelta streamFrameOps = 72 := by decide

def originalFrameImage := originalFrameOps.flatMap CallerOp.encode
def originalSetupImage := originalSetupOps.flatMap CallerOp.encode
def streamFrameImage := streamFrameOps.flatMap CallerOp.encode
def streamSetupImage := streamSetupOps.flatMap CallerOp.encode

def callerOps : List CallerOp :=
  originalFrameOps ++ originalSetupOps ++ streamFrameOps ++ streamSetupOps

def callerImage : List Nat := callerOps.flatMap CallerOp.encode

def callerHexDigit (n : Nat) : Char :=
  Char.ofNat (if n < 10 then n + 48 else n + 87)

def renderCallerOp (op : CallerOp) : List Char :=
  (op.encode.flatMap fun b => [callerHexDigit (b / 16), callerHexDigit (b % 16)]) ++ ['\n']

theorem callerImage_size : callerImage.length = 122 := by decide +kernel

theorem callerCertificate_matches :
    String.ofList (callerOps.flatMap renderCallerOp) =
      (include_str "Ext4ValidatorCaller.hex") := by
  decide +kernel

/-- Offsets are taken from the unique symbols in the final kernel linker map. -/
structure CallerOffsets where
  originalFrame : Nat
  streamFrame : Nat
  deriving DecidableEq, Repr

def CallerOffsets.originalSetup (offsets : CallerOffsets) : Nat :=
  offsets.originalFrame + 0x57

def CallerOffsets.streamSetup (offsets : CallerOffsets) : Nat :=
  offsets.streamFrame + 0x103

/-- The four caller instruction windows must be byte-for-byte linked code. -/
structure LinkedCaller (kernel : List Nat) (offsets : CallerOffsets) : Prop where
  originalFrame_bytes :
    (kernel.drop offsets.originalFrame).take originalFrameImage.length = originalFrameImage
  originalSetup_bytes :
    (kernel.drop offsets.originalSetup).take originalSetupImage.length = originalSetupImage
  streamFrame_bytes :
    (kernel.drop offsets.streamFrame).take streamFrameImage.length = streamFrameImage
  streamSetup_bytes :
    (kernel.drop offsets.streamSetup).take streamSetupImage.length = streamSetupImage

/-- Linker-map facts for the dedicated scratch page. Offsets are relative to
the kernel image; the runtime image base is page aligned and its range does not wrap 64-bit arithmetic. -/
structure KernelScratchLayout where
  imageBase : Nat
  bssStartOffset : Nat
  bssEndOffset : Nat
  memoryEndOffset : Nat
  scratchOffset : Nat
  imageBaseAligned : imageBase % 4096 = 0
  bssStart_le_scratch : bssStartOffset ≤ scratchOffset
  scratchPositive : 0 < scratchOffset
  scratchAligned : scratchOffset % 4096 = 0
  scratchPageFits : scratchOffset + 4096 ≤ bssEndOffset
  bssFitsImage : bssEndOffset ≤ memoryEndOffset
  imageSizeBound : memoryEndOffset ≤ 4194304
  imageNonwrapping : imageBase + memoryEndOffset < word64Modulus

def KernelScratchLayout.scratchAddress (layout : KernelScratchLayout) : Nat :=
  layout.imageBase + layout.scratchOffset

/-- Every byte in a virtual interval is mapped in the active kernel root. -/
def MappedRange (mapped : Nat → Prop) (base size : Nat) : Prop :=
  ∀ offset, offset < size → mapped (base + offset)

theorem scratchAddress_aligned (layout : KernelScratchLayout) :
    layout.scratchAddress % 4096 = 0 := by
  simp [KernelScratchLayout.scratchAddress, Nat.add_mod,
    layout.imageBaseAligned, layout.scratchAligned]

theorem scratchAddress_nonzero (layout : KernelScratchLayout) :
    layout.scratchAddress ≠ 0 := by
  unfold KernelScratchLayout.scratchAddress
  have hPositive := layout.scratchPositive
  omega

theorem scratchAddress_page_in_image (layout : KernelScratchLayout) :
    layout.scratchAddress + 4096 ≤ layout.imageBase + layout.memoryEndOffset := by
  unfold KernelScratchLayout.scratchAddress
  calc
    layout.imageBase + layout.scratchOffset + 4096 ≤
        layout.imageBase + layout.bssEndOffset :=
      Nat.add_le_add_left layout.scratchPageFits _
    _ ≤ layout.imageBase + layout.memoryEndOffset :=
      Nat.add_le_add_left layout.bssFitsImage _

theorem scratchAddress_nonwrapping (layout : KernelScratchLayout) :
    layout.scratchAddress + 4096 < word64Modulus := by
  calc
    layout.scratchAddress + 4096 ≤ layout.imageBase + layout.memoryEndOffset :=
      scratchAddress_page_in_image layout
    _ < word64Modulus := layout.imageNonwrapping

structure StreamContext where
  blockSize : Nat
  inodeCount : Nat
  hasFiletype : Nat
  reserved : Nat
  readBlock : Nat
  scratch : Nat
  deriving DecidableEq, Repr

structure OriginalLookupState where
  rsp : Nat
  namespaceBlockSize : Nat
  namespaceInodeCount : Nat
  namespaceFiletype : Nat
  namespaceCopyBlock : Nat
  inodePtr : Nat
  namePtr : Nat
  nameLength : Nat
  ctx : StreamContext
  rax : Nat
  rdi : Nat
  rsi : Nat
  rdx : Nat
  rcx : Nat
  returnAddress : Nat
  deriving DecidableEq, Repr

def initialOriginalState (rsp block inodeCount filetype copyBlock inode name nameLength : Nat) :
    OriginalLookupState :=
  { rsp := rsp
    namespaceBlockSize := block
    namespaceInodeCount := inodeCount
    namespaceFiletype := filetype
    namespaceCopyBlock := copyBlock
    inodePtr := inode
    namePtr := name
    nameLength := nameLength
    ctx := ⟨0, 0, 0, 0, 0, 0⟩
    rax := 0
    rdi := 0
    rsi := 0
    rdx := 0
    rcx := 0
    returnAddress := 0 }

def executeOriginalOp (layout : KernelScratchLayout) :
    CallerOp → OriginalLookupState → OriginalLookupState
  | .loadBlockSize, s => { s with rax := s.namespaceBlockSize % word32Modulus }
  | .storeBlockSize, s => { s with ctx.blockSize := s.rax }
  | .loadInodeCount, s => { s with rax := s.namespaceInodeCount % word32Modulus }
  | .storeInodeCount, s => { s with ctx.inodeCount := s.rax }
  | .loadFiletype, s => { s with rax := s.namespaceFiletype % word32Modulus }
  | .storeFiletype, s => { s with ctx.hasFiletype := s.rax }
  | .clearReserved, s => { s with ctx.reserved := 0 }
  | .loadCopyBlock, s => { s with rax := s.namespaceCopyBlock }
  | .storeReadBlock, s => { s with ctx.readBlock := s.rax }
  | .leaScratch, s => { s with rax := layout.scratchAddress }
  | .storeScratch, s => { s with ctx.scratch := s.rax }
  | .setRdiInode, s => { s with rdi := s.inodePtr }
  | .setRsiName, s => { s with rsi := s.namePtr }
  | .setEdxNameLength, s => { s with rdx := s.nameLength % word32Modulus }
  | .setRcxRsp, s => { s with rcx := s.rsp }
  | .callStream, s => { s with rsp := s.rsp - 8, returnAddress := 0x1b657 }
  | _, s => s

def runOriginalSetup (layout : KernelScratchLayout) (s : OriginalLookupState) :
    OriginalLookupState :=
  originalSetupOps.foldl (fun state op => executeOriginalOp layout op state) s

theorem originalLookupSetup_refines (layout : KernelScratchLayout)
    (s : OriginalLookupState) :
    let out := runOriginalSetup layout s
    out.ctx.blockSize = s.namespaceBlockSize % word32Modulus ∧
    out.ctx.inodeCount = s.namespaceInodeCount % word32Modulus ∧
    out.ctx.hasFiletype = s.namespaceFiletype % word32Modulus ∧
    out.ctx.reserved = 0 ∧ out.ctx.readBlock = s.namespaceCopyBlock ∧
    out.ctx.scratch = layout.scratchAddress ∧
    out.rdi = s.inodePtr ∧ out.rsi = s.namePtr ∧
    out.rdx = s.nameLength % word32Modulus ∧ out.rcx = s.rsp ∧
    out.rsp = s.rsp - 8 ∧ out.returnAddress = 0x1b657 := by
  simp [runOriginalSetup, originalSetupOps, executeOriginalOp]

structure StreamCallState where
  rsp : Nat
  scratch : Nat
  blockSize : Nat
  inodeCount : Nat
  hasFiletype : Nat
  rbx : Nat
  rbp : Nat
  r12 : Nat
  rdi : Nat
  rsi : Nat
  rdx : Nat
  rcx : Nat
  r8 : Nat
  r9 : Nat
  returnAddress : Nat
  deriving DecidableEq, Repr

def streamEntryFromOriginal (s : OriginalLookupState) : StreamCallState :=
  { rsp := s.rsp - frameDelta streamFrameOps
    scratch := s.ctx.scratch
    blockSize := s.ctx.blockSize
    inodeCount := s.ctx.inodeCount
    hasFiletype := s.ctx.hasFiletype
    rbx := s.inodePtr
    rbp := s.ctx.blockSize
    r12 := s.inodePtr
    rdi := 0
    rsi := 0
    rdx := 0
    rcx := 0
    r8 := 0
    r9 := 0
    returnAddress := 0 }

def executeStreamOp : CallerOp → StreamCallState → StreamCallState
  | .setRdiScratch, s => { s with rdi := s.scratch }
  | .setEsiBlock, s => { s with rsi := s.blockSize % word32Modulus }
  | .setEdxBlock, s => { s with rdx := s.blockSize % word32Modulus }
  | .loadEcxInodeCount, s => { s with rcx := s.inodeCount % word32Modulus }
  | .loadR8Filetype, s => { s with r8 := s.hasFiletype % word32Modulus }
  | .clearR9, s => { s with r9 := 0 }
  | .callValidator, s => { s with rsp := s.rsp - 8, returnAddress := 0x19f40 }
  | _, s => s

def runStreamSetup (s : StreamCallState) : StreamCallState :=
  streamSetupOps.foldl (fun state op => executeStreamOp op state) s

def StreamCallState.toGuardState (s : StreamCallState) : GuardState :=
  { rdi := s.rdi
    rsi := s.rsi
    rdx := s.rdx
    rcx := s.rcx
    r8 := s.r8
    r9 := s.r9
    rax := 0
    rsp := s.rsp
    rbx := s.rbx
    rbp := s.rbp
    r12 := s.r12
    r10 := 0
    r11 := 0
    saved := []
    carry := false
    zero := false }

def callerValidatorState (layout : KernelScratchLayout)
    (entryRsp block inodeCount filetype copyBlock inode name nameLength : Nat) : GuardState :=
  let original := runOriginalSetup layout
    (initialOriginalState (entryRsp - frameDelta originalFrameOps) block inodeCount filetype copyBlock
      inode name nameLength)
  let stream := runStreamSetup (streamEntryFromOriginal original)
  stream.toGuardState

theorem callerValidatorState_spec (layout : KernelScratchLayout)
    (entryRsp block inodeCount filetype copyBlock inode name nameLength : Nat) :
    let s := callerValidatorState layout entryRsp block inodeCount filetype
      copyBlock inode name nameLength
    s.rdi = layout.scratchAddress ∧ s.rsi = block % word32Modulus ∧
    s.rdx = block % word32Modulus ∧ s.rcx = inodeCount % word32Modulus ∧
    s.r8 = filetype % word32Modulus ∧ s.r9 = 0 ∧
    s.rbx = inode ∧ s.rbp = block % word32Modulus ∧ s.r12 = inode ∧
    s.rsp = entryRsp - frameDelta originalFrameOps - 8 -
      frameDelta streamFrameOps - 8 := by
  simp [callerValidatorState, runOriginalSetup, originalSetupOps, executeOriginalOp,
    initialOriginalState, runStreamSetup, streamEntryFromOriginal, streamSetupOps,
    executeStreamOp, StreamCallState.toGuardState, frameDelta, originalFrameOps,
    streamFrameOps, CallerOp.stackDelta] <;> omega

theorem callerStackAlignment (entryRsp : Nat)
    (hAbi : entryRsp % 16 = 8) (hRoom : 184 ≤ entryRsp) :
    (entryRsp - frameDelta originalFrameOps) % 16 = 0 ∧
    (entryRsp - frameDelta originalFrameOps - 8) % 16 = 8 ∧
    (entryRsp - frameDelta originalFrameOps - 8 - frameDelta streamFrameOps) % 16 = 0 ∧
    (entryRsp - frameDelta originalFrameOps - 8 - frameDelta streamFrameOps - 8) % 16 = 8 ∧
    24 ≤ entryRsp - frameDelta originalFrameOps - 8 - frameDelta streamFrameOps - 8 := by
  rw [originalFrameDelta, streamFrameDelta]
  omega

/-- The original-directory path supplies a one-block, page-aligned buffer
and the exact validator arguments. The byte contents are the successful
read-block callback's snapshot; page-table installation and callback
implementation are explicit external assumptions. -/
theorem callerScanInput (layout : KernelScratchLayout) (m : HeaderMemory)
    (entryRsp block inodeCount filetype copyBlock inode name nameLength : Nat)
    (hAbi : entryRsp % 16 = 8) (hRoom : 184 ≤ entryRsp)
    (mapped : Nat → Prop)
    (hScratchMapped : MappedRange mapped layout.scratchAddress 4096)
    (hStackMapped : MappedRange mapped (entryRsp - 184) 192)
    (hBlock : block = 1024 ∨ block = 2048 ∨ block = 4096)
    (hFiletype : filetype = 0 ∨ filetype = 1)
    (hCopyBlock : copyBlock ≠ 0)
    (hMemory : m.base = layout.scratchAddress ∧ m.bytes.size = block) :
    let s := callerValidatorState layout entryRsp block inodeCount filetype
      copyBlock inode name nameLength
    MappedRange mapped layout.scratchAddress 4096 ∧
    MappedRange mapped (entryRsp - 184) 192 ∧
    ScanInput m s ∧ ext4EntryGuard s.rdi s.rsi s.block s.flag = true ∧
    s.rdi = m.base ∧ s.rsi = m.bytes.size ∧ s.rsp % 16 = 8 ∧
    (runOriginalSetup layout (initialOriginalState (entryRsp - frameDelta originalFrameOps) block inodeCount
      filetype copyBlock inode name nameLength)).ctx.readBlock ≠ 0 := by
  have hBlock32 : block < word32Modulus := by
    rcases hBlock with h | h | h <;> simp [h, word32Modulus]
  have hFlag32 : filetype < word32Modulus := by
    rcases hFiletype with h | h <;> simp [h, word32Modulus]
  have hScratchBound : layout.scratchOffset ≤ layout.memoryEndOffset := by
    calc
      layout.scratchOffset ≤ layout.scratchOffset + 4096 := Nat.le_add_right _ _
      _ ≤ layout.bssEndOffset := layout.scratchPageFits
      _ ≤ layout.memoryEndOffset := layout.bssFitsImage
  have hBase : layout.scratchAddress < word64Modulus := by
    unfold KernelScratchLayout.scratchAddress
    calc
      layout.imageBase + layout.scratchOffset ≤
          layout.imageBase + layout.memoryEndOffset :=
        Nat.add_le_add_left hScratchBound _
      _ < word64Modulus := layout.imageNonwrapping
  have h32lt64 : word32Modulus < word64Modulus := by decide +kernel
  have hSize : block < word64Modulus := Nat.lt_trans hBlock32 h32lt64
  have hEnd : layout.scratchAddress + block < word64Modulus := by
    have hPage : layout.scratchOffset + 4096 ≤ layout.memoryEndOffset :=
      le_trans layout.scratchPageFits layout.bssFitsImage
    have hBlockLe : block ≤ 4096 := by
      rcases hBlock with h | h | h <;> omega
    have hScratchPlus : layout.scratchOffset + block ≤ layout.memoryEndOffset := by
      omega
    unfold KernelScratchLayout.scratchAddress
    calc
      layout.imageBase + layout.scratchOffset + block =
          layout.imageBase + (layout.scratchOffset + block) := by omega
      _ ≤ layout.imageBase + layout.memoryEndOffset :=
        Nat.add_le_add_left hScratchPlus _
      _ < word64Modulus := layout.imageNonwrapping
  have hSupported : supportedDirectoryBlockSize block = true := by
    rcases hBlock with h | h | h <;> simp [supportedDirectoryBlockSize, h]
  have hAccepted : ext4EntryGuard layout.scratchAddress block block filetype = true := by
    apply (ext4EntryGuard_refines _ _ _ _ hBase hSize hBlock32 hFlag32).mpr
    exact ⟨⟨scratchAddress_nonzero layout, hEnd, by omega⟩,
      ⟨hSupported, by omega⟩⟩
  let s := callerValidatorState layout entryRsp block inodeCount filetype
    copyBlock inode name nameLength
  obtain ⟨hrdi, hrsi, hrdx, hrcx, hr8, hr9, _hrbx, _hrbp, _hr12, hrsp⟩ :=
    callerValidatorState_spec layout entryRsp block inodeCount filetype
      copyBlock inode name nameLength
  have hRspAlign := callerStackAlignment entryRsp hAbi hRoom
  have hBlockState : s.block = block := by
    simp [s, GuardState.block, hrdx, Nat.mod_eq_of_lt hBlock32]
  have hFlagState : s.flag = filetype := by
    simp [s, GuardState.flag, hr8, Nat.mod_eq_of_lt hFlag32]
  have hBaseMemory : s.rdi = m.base := by rw [hrdi, hMemory.1]
  have hSizeMemory : s.rsi = m.bytes.size := by
    calc
      s.rsi = block % word32Modulus := hrsi
      _ = block := Nat.mod_eq_of_lt hBlock32
      _ = m.bytes.size := hMemory.2.symm
  have hSmall : s.rsi ≤ 4194304 := by
    rw [hrsi, Nat.mod_eq_of_lt hBlock32]
    rcases hBlock with h | h | h <;> omega
  have hMemoryEnd : m.base + m.bytes.size < word64Modulus := by
    rw [hMemory.1, hMemory.2]
    exact hEnd
  have hScan : ScanInput m s :=
    ⟨hBaseMemory, hSizeMemory, hSmall, hMemoryEnd, by
      simpa [hBlockState] using hBlock, by
      simpa [hFlagState] using hFiletype⟩
  have hBlockArg : s.rdx % word32Modulus = block := by
    rw [hrdx, Nat.mod_eq_of_lt hBlock32, Nat.mod_eq_of_lt hBlock32]
  have hFlagArg : s.r8 % word32Modulus = filetype := by
    rw [hr8, Nat.mod_eq_of_lt hFlag32, Nat.mod_eq_of_lt hFlag32]
  have hGuard : ext4EntryGuard s.rdi s.rsi s.block s.flag = true := by
    change ext4EntryGuard s.rdi s.rsi (s.rdx % word32Modulus)
      (s.r8 % word32Modulus) = true
    rw [hrdi, hrsi, Nat.mod_eq_of_lt hBlock32, hBlockArg, hFlagArg]
    exact hAccepted
  have hRsp : s.rsp % 16 = 8 := by
    rw [hrsp]
    exact hRspAlign.2.2.2.1
  have hOriginal := originalLookupSetup_refines layout
    (initialOriginalState (entryRsp - frameDelta originalFrameOps) block inodeCount filetype copyBlock
      inode name nameLength)
  rcases hOriginal with ⟨_, _, _, _, hReadBlock, _, _, _, _, _, _, _⟩
  have hReadBlockNonzero :
      (runOriginalSetup layout (initialOriginalState (entryRsp - frameDelta originalFrameOps) block inodeCount
        filetype copyBlock inode name nameLength)).ctx.readBlock ≠ 0 := by
    rw [hReadBlock]
    exact hCopyBlock
  exact ⟨hScratchMapped, hStackMapped, hScan, hGuard, hBaseMemory, hSizeMemory, hRsp, hReadBlockNonzero⟩

/-- Compose the linked caller windows with M528's complete validator proof.
The caller's stack window, BSS page mapping and successful block-copy
callback remain explicit assumptions; the return address is the linked
instruction following CALL. -/
theorem linkedCallerValidatorReturn {kernel : List Nat} {base : Nat}
    (validatorLinked : Linked kernel base) (offsets : CallerOffsets)
    (callerLinked : LinkedCaller kernel offsets)
    (layout : KernelScratchLayout) (m : HeaderMemory)
    (entryRsp block inodeCount filetype copyBlock inode name nameLength : Nat)
    (hAbi : entryRsp % 16 = 8) (hRoom : 184 ≤ entryRsp)
    (hStackNonwrapping : entryRsp + 8 < word64Modulus)
    (mapped : Nat → Prop)
    (hScratchMapped : MappedRange mapped layout.scratchAddress 4096)
    (hStackMapped : MappedRange mapped (entryRsp - 184) 192)
    (hBlock : block = 1024 ∨ block = 2048 ∨ block = 4096)
    (hFiletype : filetype = 0 ∨ filetype = 1)
    (hCopyBlock : copyBlock ≠ 0)
    (hMemory : m.base = layout.scratchAddress ∧ m.bytes.size = block) :
    let s := callerValidatorState layout entryRsp block inodeCount filetype
      copyBlock inode name nameLength
    LinkedCaller kernel offsets ∧
    MappedRange mapped layout.scratchAddress 4096 ∧
    MappedRange mapped (entryRsp - 184) 192 ∧
    ∃ pc pre t, Trace (linkedStep kernel base m) 0 s pc pre ∧
      linkedReturnAt kernel base pc pre 0x19f40 = some (0x19f40, t) ∧
      t.rax = validateDirectoryABI m.bytes s.rdi s.rsi s.block s.count s.flag s.r9 ∧
      t.rsp = s.rsp + 8 ∧ t.rbx = s.rbx ∧ t.rbp = s.rbp ∧
      t.r12 = s.r12 ∧ t.saved = s.saved := by
  obtain ⟨_hScratchMapped, _hStackMapped, _hScan, _hGuard, hBase, hSize,
      _hAlign, _hReadBlock⟩ :=
    callerScanInput layout m entryRsp block inodeCount filetype copyBlock inode
      name nameLength hAbi hRoom mapped hScratchMapped hStackMapped
      hBlock hFiletype hCopyBlock hMemory
  let s := callerValidatorState layout entryRsp block inodeCount filetype
    copyBlock inode name nameLength
  obtain ⟨hRdi, hRsi, _hRdx, _hRcx, _hR8, _hR9, _hRbx, _hRbp, _hR12, hRsp⟩ :=
    callerValidatorState_spec layout entryRsp block inodeCount filetype
      copyBlock inode name nameLength
  have hScratchBound : layout.scratchOffset ≤ layout.memoryEndOffset := by
    calc
      layout.scratchOffset ≤ layout.scratchOffset + 4096 := Nat.le_add_right _ _
      _ ≤ layout.bssEndOffset := layout.scratchPageFits
      _ ≤ layout.memoryEndOffset := layout.bssFitsImage
  have hp : s.rdi < word64Modulus := by
    rw [hRdi]
    unfold KernelScratchLayout.scratchAddress
    calc
      layout.imageBase + layout.scratchOffset ≤
          layout.imageBase + layout.memoryEndOffset :=
        Nat.add_le_add_left hScratchBound _
      _ < word64Modulus := layout.imageNonwrapping
  have hBlock32 : block < word32Modulus := by
    rcases hBlock with h | h | h <;> simp [word32Modulus, h]
  have h32lt64 : word32Modulus < word64Modulus := by decide +kernel
  have hs : s.rsi < word64Modulus := by
    rw [hRsi, Nat.mod_eq_of_lt hBlock32]
    exact Nat.lt_trans hBlock32 h32lt64
  have hRspCanonical : s.rsp = entryRsp - 160 := by
    rw [hRsp, originalFrameDelta, streamFrameDelta]
    omega
  have hStack : 24 ≤ s.rsp := by
    rw [hRspCanonical]
    omega
  have hReturn : s.rsp + 8 < word64Modulus := by
    rw [hRspCanonical]
    omega
  have buffer : ext4EntryGuard s.rdi s.rsi s.block s.flag = true →
      s.rdi = m.base ∧ s.rsi = m.bytes.size := by
    intro _
    exact ⟨hBase, hSize⟩
  have result := linkedValidatorReturn_refines validatorLinked m s 0x19f40
    hp hs hStack hReturn buffer
  exact ⟨callerLinked, hScratchMapped, hStackMapped, by
    simpa [s] using result⟩

end ProjectAssembly.Ext4.Validator
